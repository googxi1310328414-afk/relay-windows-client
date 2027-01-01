package wire

import "regexp"

// Keep registration and reconnects in the same environment namespace.
// Neither the shard, owner nor signed query is a stable routing key.
const EnvironmentSocketPath = `^/cloud-agent/[A-Za-z0-9_-]+/ws/environment/([A-Za-z0-9_-]+)/owner/[A-Za-z0-9_-]+$`

var (
	environmentRegister = regexp.MustCompile(`^/api/cloud/environment/([A-Za-z0-9_-]+)/register$`)
	environmentStatus   = regexp.MustCompile(`^/api/cloud/environment/([A-Za-z0-9_-]+)/status$`)
	environmentValidate = regexp.MustCompile(`^/api/cloud/environment/([A-Za-z0-9_-]+)/validate$`)
	environmentDelete   = regexp.MustCompile(`^/api/cloud/environment/([A-Za-z0-9_-]+)$`)
	environmentSocket   = regexp.MustCompile(EnvironmentSocketPath)
)

// EnvironmentID accepts only the registry's two exact, unescaped path shapes.
func EnvironmentID(method, path string) string {
	var parts []string
	switch method {
	case "POST":
		parts = environmentRegister.FindStringSubmatch(path)
	case "GET":
		parts = environmentSocket.FindStringSubmatch(path)
	}
	if len(parts) != 2 || len(parts[1]) > 512 {
		return ""
	}
	return parts[1]
}

// CloudEnvironmentAction matches exact, unescaped Codex Cloud Environment Registry
// lifecycle paths and returns the canonical action name alongside the validated
// environment ID (empty for environment creation).
func CloudEnvironmentAction(method, path string) (action, envID string) {
	switch method {
	case "POST":
		if path == "/api/cloud/environment" {
			return "create", ""
		}
		if parts := environmentRegister.FindStringSubmatch(path); len(parts) == 2 && len(parts[1]) <= 512 {
			return "register", parts[1]
		}
		if parts := environmentValidate.FindStringSubmatch(path); len(parts) == 2 && len(parts[1]) <= 512 {
			return "validate", parts[1]
		}
	case "GET":
		if parts := environmentStatus.FindStringSubmatch(path); len(parts) == 2 && len(parts[1]) <= 512 {
			return "status", parts[1]
		}
		if parts := environmentSocket.FindStringSubmatch(path); len(parts) == 2 && len(parts[1]) <= 512 {
			return "socket", parts[1]
		}
	case "DELETE":
		if parts := environmentDelete.FindStringSubmatch(path); len(parts) == 2 && len(parts[1]) <= 512 {
			return "delete", parts[1]
		}
	}
	return "", ""
}
