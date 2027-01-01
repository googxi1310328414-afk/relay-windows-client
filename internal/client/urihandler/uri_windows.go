//go:build windows

package urihandler

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/windows/registry"
)

const protocolKey = `Software\Classes\chatgpt-relay`

// A registration is owned only if every key and value matches what we install.
// In particular, never replace an existing handler that points to another binary.
type entry struct {
	path    string
	values  map[string]string
	subkeys uint32
}

type registryStore interface {
	read(path string) (entry, error)
	create(entry) error
	remove(path string) error
}

type userRegistry struct{}

func (userRegistry) read(path string) (entry, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.READ)
	if err != nil {
		return entry{}, err
	}
	defer key.Close()
	info, err := key.Stat()
	if err != nil {
		return entry{}, err
	}
	if info.ValueCount > 2 || info.MaxValueLen > 65536 {
		return entry{}, ErrConflict
	}
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return entry{}, err
	}
	e := entry{path: path, values: map[string]string{}, subkeys: info.SubKeyCount}
	for _, name := range names {
		value, typ, err := key.GetStringValue(name)
		if err != nil && !errors.Is(err, registry.ErrUnexpectedType) {
			return entry{}, err
		}
		if typ != registry.SZ {
			return entry{}, ErrConflict
		}
		e.values[name] = value
	}
	return e, nil
}

func (userRegistry) create(e entry) error {
	key, existed, err := registry.CreateKey(registry.CURRENT_USER, e.path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	if existed {
		key.Close()
		return ErrConflict
	}
	for name, value := range e.values {
		if err = key.SetStringValue(name, value); err != nil {
			break
		}
	}
	key.Close()
	if err != nil {
		return errors.Join(err, registry.DeleteKey(registry.CURRENT_USER, e.path))
	}
	return nil
}

func (userRegistry) remove(path string) error {
	return registry.DeleteKey(registry.CURRENT_USER, path)
}

func registration(executable string) ([]entry, error) {
	// Quote both arguments for the Windows shell protocol dispatcher. Do not
	// allow command placeholders, relative/UNC/device paths or alternate streams.
	volume := filepath.VolumeName(executable)
	base, _, _ := strings.Cut(filepath.Base(executable), ".")
	if !utf8.ValidString(executable) || !filepath.IsAbs(executable) || len(volume) != 2 ||
		!unicode.IsLetter(rune(volume[0])) || !filepath.IsLocal(executable[3:]) || !filepath.IsLocal(base) ||
		!strings.EqualFold(filepath.Ext(executable), ".exe") ||
		strings.ContainsAny(executable[len(volume):], `"%:<>|?*`) ||
		strings.IndexFunc(executable, unicode.IsControl) != -1 {
		return nil, errors.New("uri-handler: expected an absolute local executable path")
	}
	command := `"` + filepath.Clean(executable) + `" open-uri "%1"`
	return []entry{
		{protocolKey, map[string]string{"": "URL:ChatGPT Relay", "URL Protocol": ""}, 1},
		{protocolKey + `\shell`, nil, 1},
		{protocolKey + `\shell\open`, nil, 1},
		{protocolKey + `\shell\open\command`, map[string]string{"": command}, 0},
	}, nil
}

func check(store registryStore, entries []entry) (bool, error) {
	for i, want := range entries {
		got, err := store.read(want.path)
		if errors.Is(err, registry.ErrNotExist) {
			if i == 0 {
				return false, nil
			}
			return false, ErrConflict
		}
		if err != nil {
			return false, err
		}
		if got.subkeys != want.subkeys || !maps.Equal(got.values, want.values) {
			return false, ErrConflict
		}
	}
	return true, nil
}

func install(store registryStore, entries []entry) error {
	if installed, err := check(store, entries); err != nil || installed {
		return err
	}
	for i, key := range entries {
		if err := store.create(key); err != nil {
			// Only keys created by this invocation can be rolled back.
			return errors.Join(err, removeEntries(store, entries[:i]))
		}
	}
	return nil
}

// Remove leaf first, without a recursive deletion API.
func removeEntries(store registryStore, entries []entry) error {
	for i := len(entries) - 1; i >= 0; i-- {
		if err := store.remove(entries[i].path); err != nil {
			return err
		}
	}
	return nil
}

func parseRelayCommandExecutable(cmd string) (string, bool) {
	const suffix = `" open-uri "%1"`
	if !strings.HasPrefix(cmd, `"`) || !strings.HasSuffix(cmd, suffix) {
		return "", false
	}
	exe := cmd[1 : len(cmd)-len(suffix)]
	if exe == "" || strings.Contains(exe, `"`) {
		return "", false
	}
	if !strings.EqualFold(filepath.Base(exe), "relay-client.exe") {
		return "", false
	}
	return exe, true
}

func existingOwnedRelayExecutable(store registryStore, entries []entry) (string, bool) {
	if len(entries) != 4 {
		return "", false
	}
	for i := 0; i < 3; i++ {
		got, err := store.read(entries[i].path)
		if err != nil {
			return "", false
		}
		if got.subkeys != entries[i].subkeys || !maps.Equal(got.values, entries[i].values) {
			return "", false
		}
	}
	cmdGot, err := store.read(entries[3].path)
	if err != nil || cmdGot.subkeys != 0 || len(cmdGot.values) != 1 {
		return "", false
	}
	rawCmd, ok := cmdGot.values[""]
	if !ok {
		return "", false
	}
	return parseRelayCommandExecutable(rawCmd)
}

func installForce(store registryStore, entries []entry, allowReplace func(existingExe string) bool) error {
	installed, err := check(store, entries)
	if err == nil {
		if installed {
			return nil
		}
		return install(store, entries)
	}
	if !errors.Is(err, ErrConflict) {
		return err
	}
	existingExe, owned := existingOwnedRelayExecutable(store, entries)
	if !owned || (allowReplace != nil && !allowReplace(existingExe)) {
		return ErrConflict
	}
	if rerr := removeEntries(store, entries); rerr != nil {
		return rerr
	}
	return install(store, entries)
}

func uninstall(store registryStore, entries []entry) error {
	if installed, err := check(store, entries); err != nil || !installed {
		return err
	}
	return removeEntries(store, entries)
}

var registrationMu sync.Mutex

// Registration APIs refuse real registry access in isolated CLI test runs.
func Install(executable string) error {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ErrUnsupported
	}
	entries, err := registration(executable)
	if err != nil {
		return err
	}
	info, err := os.Lstat(executable)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("uri-handler: expected a regular executable file")
	}
	registrationMu.Lock()
	defer registrationMu.Unlock()
	return install(userRegistry{}, entries)
}

// InstallForce replaces an existing ChatGPT Relay registration that points to a moved
// relay-client.exe while still refusing foreign apps or unexpected registry subkeys/values.
func InstallForce(executable string) error {
	return installWithPolicy(executable, func(string) bool { return true })
}

// InstallIfStale replaces an existing ChatGPT Relay registration only when the previously
// registered relay-client.exe no longer exists on disk (e.g., after moving/renaming its folder).
func InstallIfStale(executable string) error {
	return installWithPolicy(executable, func(existingExe string) bool {
		_, err := os.Lstat(existingExe)
		return os.IsNotExist(err)
	})
}

func installWithPolicy(executable string, allowReplace func(existingExe string) bool) error {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ErrUnsupported
	}
	entries, err := registration(executable)
	if err != nil {
		return err
	}
	info, err := os.Lstat(executable)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("uri-handler: expected a regular executable file")
	}
	registrationMu.Lock()
	defer registrationMu.Unlock()
	return installForce(userRegistry{}, entries, allowReplace)
}

func Uninstall() error {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return ErrUnsupported
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	entries, err := registration(exe)
	if err != nil {
		return err
	}
	registrationMu.Lock()
	defer registrationMu.Unlock()
	return uninstall(userRegistry{}, entries)
}

func Status(executable string) (bool, error) {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return false, ErrUnsupported
	}
	entries, err := registration(executable)
	if err != nil {
		return false, err
	}
	registrationMu.Lock()
	defer registrationMu.Unlock()
	return check(userRegistry{}, entries)
}

// IsStale reports whether an existing ChatGPT Relay URI registration points to a
// relay-client.exe path that no longer exists on disk (e.g. after moving/renaming
// the client folder). Foreign apps or still-existing relay-client.exe return false.
func IsStale(executable string) bool {
	if os.Getenv("CHATGPT_RELAY_REGISTRY_TEST") == "1" {
		return false
	}
	entries, err := registration(executable)
	if err != nil {
		return false
	}
	registrationMu.Lock()
	defer registrationMu.Unlock()
	existingExe, owned := existingOwnedRelayExecutable(userRegistry{}, entries)
	if !owned || existingExe == "" {
		return false
	}
	_, statErr := os.Lstat(existingExe)
	return os.IsNotExist(statErr)
}
