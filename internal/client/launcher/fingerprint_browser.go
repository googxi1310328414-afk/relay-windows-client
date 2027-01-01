package launcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"chatgpt-relay/internal/client/catrust"
	"chatgpt-relay/internal/client/config"
)

const (
	DefaultAdsPowerAPIURL     = "http://127.0.0.1:50325"
	DefaultFingerprintSiteURL = "https://claude.ai"
)

// DeviceFingerprint describes a deterministic, internally consistent browser fingerprint
// bound to a Relay device (never containing or exposing real upstream secrets).
type DeviceFingerprint struct {
	ProfileHash         string   `json:"profile_hash"`
	Platform            string   `json:"platform"`
	ScreenWidth         int      `json:"screen_width"`
	ScreenHeight        int      `json:"screen_height"`
	DeviceScaleFactor   float64  `json:"device_scale_factor"`
	HardwareConcurrency int      `json:"hardware_concurrency"`
	DeviceMemory        int      `json:"device_memory"`
	WebGLVendor         string   `json:"webgl_vendor"`
	WebGLRenderer       string   `json:"webgl_renderer"`
	CanvasSeed          uint32   `json:"canvas_seed"`
	AudioSeed           uint32   `json:"audio_seed"`
	Locale              string   `json:"locale"`
	Languages           []string `json:"languages"`
	Timezone            string   `json:"timezone"`
}

// AdsPowerStatus summarizes locally detected AdsPower Global installation & Local API reachability.
type AdsPowerStatus struct {
	BinaryPath string `json:"binary_path,omitempty"`
	APIURL     string `json:"api_url"`
	APIReady   bool   `json:"api_ready"`
}

// FingerprintBrowserLaunchOptions configures launching an isolated anti-detect fingerprint browser
// (either built-in Chromium with deterministic MV3 fingerprint guard or AdsPower Local API).
type FingerprintBrowserLaunchOptions struct {
	Engine            string // "auto" (default), "chromium", or "adspower"
	StartURL          string // "https://claude.ai" (default) or "https://chatgpt.com"
	Timezone          string // Optional IANA timezone override (e.g. "America/New_York", "Asia/Taipei")
	ExplicitBrowser   string // Optional explicit Chromium/Chrome/Edge path
	AdsPowerAPIURL    string // Optional loopback AdsPower Local API URL (default http://127.0.0.1:50325)
	AdsPowerAPIKey    string // Optional AdsPower API key (defaults to ADS_API_KEY env var)
	AdsPowerProfileID string // Optional AdsPower profile ID to reuse
	ProxyURL          string // Local daemon proxy URL (defaults to http://<DaemonProxyAddr>)
	Bundles           catrust.BundlePaths
	Paths             config.Paths
	Binding           *config.Binding
	ProfileDir        string // Optional isolated override (defaults to Paths.FingerprintBrowserProfileDir())
	CDPPort           int    // Optional explicit loopback CDP port (0 uses ephemeral DevToolsActivePort)
	InProcessCDPGuard bool   // Run CDP anti-detect guard in a goroutine (for long-lived daemon launches)
	ClientBin         string // Optional relay-client executable path to spawn detached _fp-cdp-guard helper
	DisableCDPGuard   bool   // Disable CDP guard (unit tests or pure extension mode)
}

// FingerprintBrowserLaunch holds the prepared command (for built-in Chromium) or active AdsPower launch info.
type FingerprintBrowserLaunch struct {
	Engine          string
	Cmd             *exec.Cmd
	Description     string
	StartURL        string
	ProxyURL        string
	ProfileDir      string
	UserDataDir     string
	ExtensionDir    string
	ConfigPath      string
	CDPPort         int
	AdsPowerProfile string
	Fingerprint     DeviceFingerprint
	existingCDP     bool
}

var (
	fpGPUProfilesWindows = [][2]string{
		{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
		{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
		{"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"},
		{"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"},
		{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER Direct3D11 vs_5_0 ps_5_0, D3D11)"},
	}
	fpGPUProfilesDarwin = [][2]string{
		{"Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"},
		{"Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)"},
		{"Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)"},
	}
	fpGPUProfilesLinux = [][2]string{
		{"Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 770 (ADL-S GT1), OpenGL 4.6)"},
		{"Google Inc. (NVIDIA)", "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.6.0)"},
		{"Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 (radeonsi, navi23, LLVM 17.0.6), OpenGL 4.6)"},
	}
)

func fpGPUProfilesForOS(goos string) [][2]string {
	switch goos {
	case "darwin":
		return fpGPUProfilesDarwin
	case "linux":
		return fpGPUProfilesLinux
	default:
		return fpGPUProfilesWindows
	}
}

var fpScreens = []struct {
	w, h int
	dpr  float64
}{
	{1920, 1080, 1.0},
	{1920, 1080, 1.25},
	{1440, 900, 1.0},
	{2560, 1440, 1.25},
	{1680, 1050, 1.0},
}

// GenerateDeviceFingerprint produces a stable, realistic desktop browser fingerprint
// derived strictly from non-secret device identity fields.
func GenerateDeviceFingerprint(b *config.Binding, timezone string) DeviceFingerprint {
	seed := "relay-fp-default"
	if b != nil {
		if id := strings.TrimSpace(b.DeviceID); id != "" {
			seed = "relay-fp:" + id
		} else if acct := strings.TrimSpace(b.DummyAccountID); acct != "" {
			seed = "relay-fp:" + acct
		}
	}
	sum := sha256.Sum256([]byte(seed))
	scr := fpScreens[int(sum[0])%len(fpScreens)]
	gpus := fpGPUProfilesForOS(runtime.GOOS)
	gpu := gpus[int(sum[1])%len(gpus)]
	cores := []int{4, 8, 12, 16}[int(sum[2])%4]
	// W3C Device Memory API caps Chromium navigator.deviceMemory at 8 GB (valid set: 0.25..8).
	mem := []int{4, 8}[int(sum[3])%2]
	canvasSeed := binary.BigEndian.Uint32(sum[4:8])%997 + 1
	audioSeed := binary.BigEndian.Uint32(sum[8:12])%991 + 1

	platform := "Win32"
	if runtime.GOOS == "darwin" {
		platform = "MacIntel"
	} else if runtime.GOOS == "linux" {
		platform = "Linux x86_64"
	}

	tz := strings.TrimSpace(timezone)
	if tz == "" {
		tz = "America/New_York"
	}
	return DeviceFingerprint{
		ProfileHash:         hex.EncodeToString(sum[:6]),
		Platform:            platform,
		ScreenWidth:         scr.w,
		ScreenHeight:        scr.h,
		DeviceScaleFactor:   scr.dpr,
		HardwareConcurrency: cores,
		DeviceMemory:        mem,
		WebGLVendor:         gpu[0],
		WebGLRenderer:       gpu[1],
		CanvasSeed:          canvasSeed,
		AudioSeed:           audioSeed,
		Locale:              "en-US",
		Languages:           []string{"en-US", "en"},
		Timezone:            tz,
	}
}

// BuildFingerprintWorkerScript generates the anti-detect JS payload injected into
// classic/module/nested/data Web Workers (and CDP worker/service_worker targets) so
// WorkerNavigator, OffscreenCanvas 2D/WebGL, and nested workers stay coherent with Main World.
func BuildFingerprintWorkerScript(fp DeviceFingerprint) (string, error) {
	cfgBytes, err := json.Marshal(fp)
	if err != nil {
		return "", err
	}
	script := fmt.Sprintf(`(function __relayWorkerGuard(cfg) {
  const origFnToString = Function.prototype.toString;
  const wInitSentinel = "__r_winit_" + String(cfg.canvas_seed || 1);
  try {
    if (origFnToString.call(origFnToString, wInitSentinel) === wInitSentinel) return;
  } catch (_) {}
  const nativeFnMap = new WeakMap();
  const selfPatchSrc = "(" + origFnToString.call(__relayWorkerGuard) + ")(" + JSON.stringify(cfg) + ");\n";
  const markNative = (fn, name) => {
    try {
      const label = typeof name === "string" ? name : (fn.name || "");
      nativeFnMap.set(fn, "function " + label + "() { [native code] }");
    } catch (_) {}
    return fn;
  };
  const wrapFn = (orig, impl, nameOverride) => {
    const p = new Proxy(orig, {
      apply(target, thisArg, argList) { return impl(target, thisArg, argList); },
    });
    return markNative(p, typeof nameOverride === "string" ? nameOverride : (orig.name || ""));
  };
  try {
    const wrappedToString = wrapFn(origFnToString, (target, thisArg, argList) => {
      if (argList.length === 1 && argList[0] === wInitSentinel) return wInitSentinel;
      if (nativeFnMap.has(thisArg)) return nativeFnMap.get(thisArg);
      return Reflect.apply(target, thisArg, argList);
    }, "toString");
    Object.defineProperty(Function.prototype, "toString", {
      value: wrappedToString,
      writable: true,
      configurable: true,
    });
  } catch (_) {}
  const def = (proto, prop, valFn) => {
    try {
      if (!proto) return;
      const desc = Object.getOwnPropertyDescriptor(proto, prop);
      if (!desc || typeof desc.get !== "function") return;
      const getter = wrapFn(desc.get, (target, thisArg, argList) => {
        Reflect.apply(target, thisArg, argList);
        return valFn();
      }, "get " + prop);
      Object.defineProperty(proto, prop, {
        get: getter,
        set: desc.set,
        enumerable: desc.enumerable,
        configurable: desc.configurable,
      });
    } catch (_) {}
  };
  if (typeof WorkerNavigator !== "undefined" && WorkerNavigator.prototype) {
    def(WorkerNavigator.prototype, "hardwareConcurrency", () => cfg.hardware_concurrency);
    def(WorkerNavigator.prototype, "deviceMemory", () => cfg.device_memory);
    if (cfg.platform) def(WorkerNavigator.prototype, "platform", () => cfg.platform);
    if (Array.isArray(cfg.languages) && cfg.languages.length > 0) {
      def(WorkerNavigator.prototype, "language", () => cfg.languages[0]);
      def(WorkerNavigator.prototype, "languages", () => Object.freeze([...cfg.languages]));
    }
  }
  const patchWebGL = (Ctor) => {
    if (!Ctor || !Ctor.prototype || !Ctor.prototype.getParameter) return;
    const orig = Ctor.prototype.getParameter;
    const wrapped = new Proxy(orig, {
      apply(target, thisArg, argList) {
        const res = Reflect.apply(target, thisArg, argList);
        const param = argList[0];
        if (param === 37445 && res !== null) return cfg.webgl_vendor;
        if (param === 37446 && res !== null) return cfg.webgl_renderer;
        return res;
      },
    });
    markNative(wrapped, "getParameter");
    Ctor.prototype.getParameter = wrapped;
  };
  if (typeof WebGLRenderingContext !== "undefined") patchWebGL(WebGLRenderingContext);
  if (typeof WebGL2RenderingContext !== "undefined") patchWebGL(WebGL2RenderingContext);
  const cSeed = Number(cfg.canvas_seed) || 1;
  const cDelta = (cSeed %% 2 === 0) ? 1 : -1;
  const perturbImageData = (img) => {
    const d = img && img.data;
    if (!d || d.length < 4) return img;
    const totalPx = d.length >>> 2;
    const step = totalPx > 65536 ? Math.ceil(totalPx / 65536) : 1;
    const opaque = [];
    const semi = [];
    for (let px = 0; px < totalPx; px += step) {
      const off = px << 2;
      const a = d[off + 3];
      if (a === 255) opaque.push(off);
      else if (a >= 16 && semi.length < 256) semi.push(off);
    }
    const pool = opaque.length > 0 ? opaque : semi;
    if (pool.length === 0) return img;
    const ch1 = cSeed %% 3;
    const off1 = pool[cSeed %% pool.length];
    const v1 = d[off1 + ch1];
    d[off1 + ch1] = v1 === 255 ? 254 : (v1 === 0 ? 1 : v1 + cDelta);
    if (pool.length > 1) {
      const ch2 = (ch1 + 1) %% 3;
      const off2 = pool[(cSeed * 17 + 3) %% pool.length];
      const v2 = d[off2 + ch2];
      d[off2 + ch2] = v2 === 255 ? 254 : (v2 === 0 ? 1 : v2 - cDelta);
    }
    return img;
  };
  if (typeof OffscreenCanvasRenderingContext2D !== "undefined" && OffscreenCanvasRenderingContext2D.prototype.getImageData) {
    const origOCGet = OffscreenCanvasRenderingContext2D.prototype.getImageData;
    OffscreenCanvasRenderingContext2D.prototype.getImageData = wrapFn(origOCGet, (target, thisArg, argList) => {
      return perturbImageData(Reflect.apply(target, thisArg, argList));
    }, "getImageData");
    if (typeof OffscreenCanvas !== "undefined" && OffscreenCanvas.prototype.convertToBlob) {
      const origCTB = OffscreenCanvas.prototype.convertToBlob;
      OffscreenCanvas.prototype.convertToBlob = wrapFn(origCTB, (target, thisArg, argList) => {
        if (!(thisArg instanceof OffscreenCanvas)) return Reflect.apply(target, thisArg, argList);
        try {
          if (thisArg.width > 0 && thisArg.height > 0 && thisArg.width <= 4096 && thisArg.height <= 4096) {
            const clone = new OffscreenCanvas(thisArg.width, thisArg.height);
            const c2 = clone.getContext("2d");
            if (c2) {
              c2.drawImage(thisArg, 0, 0);
              const img = origOCGet.call(c2, 0, 0, thisArg.width, thisArg.height);
              if (img && img.data && img.data.length >= 4) {
                perturbImageData(img);
                c2.putImageData(img, 0, 0);
                return Reflect.apply(target, clone, argList);
              }
            }
          }
        } catch (_) {}
        return Reflect.apply(target, thisArg, argList);
      }, "convertToBlob");
    }
  }
  try {
    if (typeof self !== "undefined" && typeof self.Worker === "function" && typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
      const blobReg = new Map();
      const origCreateURL = URL.createObjectURL;
      const origRevokeURL = URL.revokeObjectURL;
      URL.createObjectURL = wrapFn(origCreateURL, (target, thisArg, argList) => {
        const u = Reflect.apply(target, thisArg, argList);
        if (typeof u === "string" && argList[0] instanceof Blob) {
          if (blobReg.size >= 64) {
            const fk = blobReg.keys().next().value;
            if (fk !== undefined) blobReg.delete(fk);
          }
          blobReg.set(u, argList[0]);
        }
        return u;
      }, "createObjectURL");
      if (typeof origRevokeURL === "function") {
        URL.revokeObjectURL = wrapFn(origRevokeURL, (target, thisArg, argList) => {
          const k = typeof argList[0] === "string" ? argList[0] : (argList[0] instanceof URL ? argList[0].href : "");
          if (k) blobReg.delete(k);
          return Reflect.apply(target, thisArg, argList);
        }, "revokeObjectURL");
      }
      const decodeData = (u) => {
        if (typeof u !== "string" || !u.toLowerCase().startsWith("data:")) return null;
        const idx = u.indexOf(",");
        if (idx < 0) return null;
        const meta = u.slice(5, idx).toLowerCase();
        const mime = (meta.split(";")[0] || "").trim();
        if (mime && mime !== "application/javascript" && mime !== "text/javascript" && mime !== "application/ecmascript" && mime !== "text/ecmascript") return null;
        const payload = u.slice(idx + 1);
        if (meta.includes(";base64")) {
          const bin = atob(payload);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          return new Blob([bytes], { type: "application/javascript" });
        }
        return new Blob([decodeURIComponent(payload)], { type: "application/javascript" });
      };
      const OrigNestedWorker = self.Worker;
      const WrappedNested = new Proxy(OrigNestedWorker, {
        construct(target, argList, newTarget) {
          try {
            const spec = argList[0];
            const opts = argList[1];
            const isMod = !!(opts && typeof opts === "object" && opts.type === "module");
            const urlStr = typeof spec === "string" ? spec : (spec instanceof URL ? spec.href : "");
            const origBlob = (urlStr && blobReg.has(urlStr)) ? blobReg.get(urlStr) : decodeData(urlStr);
            if (origBlob) {
              const toRevoke = [];
              const innerUrl = origCreateURL.call(URL, origBlob);
              toRevoke.push(innerUrl);
              let wrapCode;
              if (isMod) {
                const pUrl = origCreateURL.call(URL, new Blob([selfPatchSrc], { type: "application/javascript" }));
                toRevoke.push(pUrl);
                wrapCode = "import " + JSON.stringify(pUrl) + ";\nimport " + JSON.stringify(innerUrl) + ";\n";
              } else {
                wrapCode = selfPatchSrc + "\n;importScripts(" + JSON.stringify(innerUrl) + ");\n";
              }
              const wUrl = origCreateURL.call(URL, new Blob([wrapCode], { type: "application/javascript" }));
              toRevoke.push(wUrl);
              const inst = Reflect.construct(target, [wUrl, ...argList.slice(1)], newTarget === WrappedNested ? target : newTarget);
              setTimeout(() => { for (const u of toRevoke) { try { origRevokeURL && origRevokeURL.call(URL, u); } catch (_) {} } }, 60000);
              return inst;
            }
          } catch (_) {}
          return Reflect.construct(target, argList, newTarget === WrappedNested ? target : newTarget);
        },
      });
      markNative(WrappedNested, "Worker");
      self.Worker = WrappedNested;
    }
  } catch (_) {}
})(%s);
`, string(cfgBytes))
	return script, nil
}

// BuildFingerprintInitScript generates the deterministic anti-detect MAIN-world JS payload
// shared by both the MV3 extension and Chrome 137+/159+ CDP Page.addScriptToEvaluateOnNewDocument.
func BuildFingerprintInitScript(fp DeviceFingerprint) (string, error) {
	cfgBytes, err := json.Marshal(fp)
	if err != nil {
		return "", err
	}
	workerScript, err := BuildFingerprintWorkerScript(fp)
	if err != nil {
		return "", err
	}
	workerScriptJSON, err := json.Marshal(workerScript)
	if err != nil {
		return "", err
	}
	bkSum := sha256.Sum256([]byte(fp.ProfileHash + "|v1691"))
	bridgeKeyJSON, err := json.Marshal("__r_tsb_" + hex.EncodeToString(bkSum[:10]))
	if err != nil {
		return "", err
	}
	script := fmt.Sprintf(`(() => {
  const cfg = %s;
  const bridgeKey = %s;
  const initSentinel = bridgeKey + ":init";
  const origFnToString = Function.prototype.toString;
  try {
    if (origFnToString.call(origFnToString, initSentinel) === initSentinel) return;
  } catch (_) {}
  const workerPatch = %s;
  const nativeFnMap = new WeakMap();
  const regNative = (fn, text) => {
    nativeFnMap.set(fn, text);
    try {
      if (typeof window !== "undefined" && window.top && window.top !== window) {
        window.top.Function.prototype.toString.call(fn, bridgeKey, text);
      }
    } catch (_) {}
  };
  const markNative = (fn, name) => {
    try {
      const label = typeof name === "string" ? name : (fn.name || "");
      regNative(fn, "function " + label + "() { [native code] }");
    } catch (_) {}
    return fn;
  };
  const wrapFn = (orig, impl, nameOverride) => {
    const p = new Proxy(orig, {
      apply(target, thisArg, argList) { return impl(target, thisArg, argList); },
    });
    return markNative(p, typeof nameOverride === "string" ? nameOverride : (orig.name || ""));
  };
  const wrappedToString = wrapFn(origFnToString, (target, thisArg, argList) => {
    if (argList.length === 1 && argList[0] === initSentinel) return initSentinel;
    if (argList.length === 2 && argList[0] === bridgeKey && typeof argList[1] === "string" && typeof thisArg === "function") {
      nativeFnMap.set(thisArg, argList[1]);
      return "";
    }
    if (argList.length === 1 && argList[0] === bridgeKey) {
      return nativeFnMap.has(thisArg) ? nativeFnMap.get(thisArg) : null;
    }
    if (nativeFnMap.has(thisArg)) return nativeFnMap.get(thisArg);
    if (typeof window !== "undefined" && window.top && window.top !== window && typeof thisArg === "function") {
      try {
        const fromTop = window.top.Function.prototype.toString.call(thisArg, bridgeKey);
        if (typeof fromTop === "string") return fromTop;
      } catch (_) {}
    }
    return Reflect.apply(target, thisArg, argList);
  }, "toString");
  try {
    Object.defineProperty(Function.prototype, "toString", {
      value: wrappedToString,
      writable: true,
      configurable: true,
    });
  } catch (_) {}

  const def = (obj, prop, valFn) => {
    try {
      const desc = Object.getOwnPropertyDescriptor(obj, prop);
      if (!desc || typeof desc.get !== "function") return;
      const getter = wrapFn(desc.get, (target, thisArg, argList) => {
        Reflect.apply(target, thisArg, argList);
        return valFn();
      }, "get " + prop);
      Object.defineProperty(obj, prop, {
        get: getter,
        set: desc.set,
        enumerable: desc.enumerable,
        configurable: desc.configurable,
      });
    } catch (_) {}
  };
  if (navigator.webdriver === true) {
    def(Navigator.prototype, "webdriver", () => false);
  }
  def(Navigator.prototype, "hardwareConcurrency", () => cfg.hardware_concurrency);
  def(Navigator.prototype, "deviceMemory", () => cfg.device_memory);
  if (cfg.platform) {
    def(Navigator.prototype, "platform", () => cfg.platform);
  }
  if (Array.isArray(cfg.languages) && cfg.languages.length > 0) {
    def(Navigator.prototype, "language", () => cfg.languages[0]);
    def(Navigator.prototype, "languages", () => Object.freeze([...cfg.languages]));
  }
  def(Screen.prototype, "width", () => cfg.screen_width);
  def(Screen.prototype, "height", () => cfg.screen_height);
  def(Screen.prototype, "availWidth", () => cfg.screen_width);
  def(Screen.prototype, "availHeight", () => Math.max(600, cfg.screen_height - 40));
  def(Screen.prototype, "colorDepth", () => 24);
  def(Screen.prototype, "pixelDepth", () => 24);
  const alignWinGeom = (prop, computeFn) => {
    const owner = Object.getOwnPropertyDescriptor(window, prop) ? window : Window.prototype;
    const desc = Object.getOwnPropertyDescriptor(owner, prop);
    if (!desc || typeof desc.get !== "function") return;
    const getter = wrapFn(desc.get, (target, thisArg, argList) => {
      const raw = Reflect.apply(target, thisArg, argList);
      return computeFn(raw);
    }, "get " + prop);
    try {
      Object.defineProperty(owner, prop, {
        get: getter,
        set: desc.set,
        enumerable: desc.enumerable,
        configurable: desc.configurable,
      });
    } catch (_) {}
  };
  alignWinGeom("outerWidth", (raw) => {
    const iw = window.innerWidth || 0;
    const maxW = cfg.screen_width;
    if (raw >= iw && raw <= maxW && raw > 0) return raw;
    return Math.min(maxW, iw + 16);
  });
  alignWinGeom("outerHeight", (raw) => {
    const ih = window.innerHeight || 0;
    const maxH = Math.max(600, cfg.screen_height - 40);
    if (raw > ih && raw <= maxH) return raw;
    const desired = ih + 88;
    return desired <= maxH ? desired : Math.min(cfg.screen_height, Math.max(ih + 40, maxH));
  });
  const patchWebGL = (Ctor) => {
    if (!Ctor || !Ctor.prototype || !Ctor.prototype.getParameter) return;
    const orig = Ctor.prototype.getParameter;
    const wrapped = new Proxy(orig, {
      apply(target, thisArg, argList) {
        const res = Reflect.apply(target, thisArg, argList);
        const param = argList[0];
        if (param === 37445 && res !== null) return cfg.webgl_vendor;
        if (param === 37446 && res !== null) return cfg.webgl_renderer;
        return res;
      },
    });
    markNative(wrapped, "getParameter");
    Ctor.prototype.getParameter = wrapped;
  };
  patchWebGL(window.WebGLRenderingContext);
  patchWebGL(window.WebGL2RenderingContext);
  const canvasDelta = (cfg.canvas_seed %% 2 === 0) ? 1 : -1;
  const perturbImageData = (img) => {
    const d = img && img.data;
    if (!d || d.length < 4) return img;
    const totalPx = d.length >>> 2;
    const step = totalPx > 65536 ? Math.ceil(totalPx / 65536) : 1;
    const opaque = [];
    const semi = [];
    for (let px = 0; px < totalPx; px += step) {
      const off = px << 2;
      const a = d[off + 3];
      if (a === 255) opaque.push(off);
      else if (a >= 16 && semi.length < 256) semi.push(off);
    }
    const pool = opaque.length > 0 ? opaque : semi;
    if (pool.length === 0) return img;
    const ch1 = cfg.canvas_seed %% 3;
    const off1 = pool[cfg.canvas_seed %% pool.length];
    const v1 = d[off1 + ch1];
    d[off1 + ch1] = v1 === 255 ? 254 : (v1 === 0 ? 1 : v1 + canvasDelta);
    if (pool.length > 1) {
      const ch2 = (ch1 + 1) %% 3;
      const off2 = pool[(cfg.canvas_seed * 17 + 3) %% pool.length];
      const v2 = d[off2 + ch2];
      d[off2 + ch2] = v2 === 255 ? 254 : (v2 === 0 ? 1 : v2 - canvasDelta);
    }
    return img;
  };
  if (window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype.getImageData) {
    const origGet = CanvasRenderingContext2D.prototype.getImageData;
    const wrappedGet = wrapFn(origGet, (target, thisArg, argList) => {
      return perturbImageData(Reflect.apply(target, thisArg, argList));
    }, "getImageData");
    CanvasRenderingContext2D.prototype.getImageData = wrappedGet;
    const buildNoisyClone = (src) => {
      try {
        if (!src || !src.width || !src.height || src.width > 4096 || src.height > 4096) return null;
        const clone = document.createElement("canvas");
        clone.width = src.width;
        clone.height = src.height;
        const ctx = clone.getContext("2d");
        if (!ctx) return null;
        ctx.drawImage(src, 0, 0);
        const img = origGet.call(ctx, 0, 0, src.width, src.height);
        if (img && img.data && img.data.length >= 4) {
          perturbImageData(img);
          ctx.putImageData(img, 0, 0);
          return clone;
        }
      } catch (_) {}
      return null;
    };
    if (window.HTMLCanvasElement) {
      if (HTMLCanvasElement.prototype.toDataURL) {
        const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
        const wrappedToDataURL = wrapFn(origToDataURL, (target, thisArg, argList) => {
          if (!(thisArg instanceof HTMLCanvasElement)) return Reflect.apply(target, thisArg, argList);
          const clone = buildNoisyClone(thisArg);
          return Reflect.apply(target, clone || thisArg, argList);
        }, "toDataURL");
        HTMLCanvasElement.prototype.toDataURL = wrappedToDataURL;
      }
      if (HTMLCanvasElement.prototype.toBlob) {
        const origToBlob = HTMLCanvasElement.prototype.toBlob;
        const wrappedToBlob = wrapFn(origToBlob, (target, thisArg, argList) => {
          if (!(thisArg instanceof HTMLCanvasElement)) return Reflect.apply(target, thisArg, argList);
          const clone = buildNoisyClone(thisArg);
          return Reflect.apply(target, clone || thisArg, argList);
        }, "toBlob");
        HTMLCanvasElement.prototype.toBlob = wrappedToBlob;
      }
    }
    if (typeof OffscreenCanvasRenderingContext2D !== "undefined" && OffscreenCanvasRenderingContext2D.prototype.getImageData) {
      const origOCGet = OffscreenCanvasRenderingContext2D.prototype.getImageData;
      OffscreenCanvasRenderingContext2D.prototype.getImageData = wrapFn(origOCGet, (target, thisArg, argList) => {
        return perturbImageData(Reflect.apply(target, thisArg, argList));
      }, "getImageData");
      if (typeof OffscreenCanvas !== "undefined" && OffscreenCanvas.prototype.convertToBlob) {
        const origCTB = OffscreenCanvas.prototype.convertToBlob;
        OffscreenCanvas.prototype.convertToBlob = wrapFn(origCTB, (target, thisArg, argList) => {
          if (!(thisArg instanceof OffscreenCanvas)) return Reflect.apply(target, thisArg, argList);
          try {
            if (thisArg.width > 0 && thisArg.height > 0 && thisArg.width <= 4096 && thisArg.height <= 4096) {
              const clone = new OffscreenCanvas(thisArg.width, thisArg.height);
              const c2 = clone.getContext("2d");
              if (c2) {
                c2.drawImage(thisArg, 0, 0);
                const img = origOCGet.call(c2, 0, 0, thisArg.width, thisArg.height);
                if (img && img.data && img.data.length >= 4) {
                  perturbImageData(img);
                  c2.putImageData(img, 0, 0);
                  return Reflect.apply(target, clone, argList);
                }
              }
            }
          } catch (_) {}
          return Reflect.apply(target, thisArg, argList);
        }, "convertToBlob");
      }
    }
  }
  if (window.AudioBuffer && AudioBuffer.prototype.getChannelData) {
    const origChan = AudioBuffer.prototype.getChannelData;
    const origCopyFrom = AudioBuffer.prototype.copyFromChannel;
    const eps1 = ((cfg.audio_seed %% 89) + 11) * 1e-7;
    const eps2 = (((cfg.audio_seed * 7) %% 83) + 7) * 1e-7;
    const eps3 = (((cfg.audio_seed * 13) %% 79) + 5) * 1e-7;
    const patchedAudioBuffers = new WeakSet();
    const patchChannelArr = (arr) => {
      if (arr && arr.length > 0 && !patchedAudioBuffers.has(arr)) {
        try {
          const pos = cfg.audio_seed %% arr.length;
          arr[pos] = arr[pos] + eps1;
          if (arr.length > 4500) {
            const tailLen = arr.length - 4500;
            const t1 = 4500 + ((cfg.audio_seed * 13) %% tailLen);
            const t2 = 4500 + ((cfg.audio_seed * 29 + 7) %% tailLen);
            const t3 = 4500 + ((cfg.audio_seed * 47 + 19) %% tailLen);
            arr[t1] = arr[t1] + eps1;
            arr[t2] = arr[t2] + eps2;
            arr[t3] = arr[t3] + eps3;
          }
          patchedAudioBuffers.add(arr);
        } catch (_) {}
      }
      return arr;
    };
    const wrappedChan = new Proxy(origChan, {
      apply(target, thisArg, argList) {
        return patchChannelArr(Reflect.apply(target, thisArg, argList));
      },
    });
    markNative(wrappedChan, "getChannelData");
    AudioBuffer.prototype.getChannelData = wrappedChan;
    if (origCopyFrom) {
      const wrappedCopyFrom = new Proxy(origCopyFrom, {
        apply(target, thisArg, argList) {
          if (thisArg instanceof AudioBuffer && argList.length >= 2) {
            try {
              patchChannelArr(origChan.call(thisArg, argList[1]));
            } catch (_) {}
          }
          return Reflect.apply(target, thisArg, argList);
        },
      });
      markNative(wrappedCopyFrom, "copyFromChannel");
      AudioBuffer.prototype.copyFromChannel = wrappedCopyFrom;
    }
  }
  if (cfg.timezone && window.Intl && Intl.DateTimeFormat && Intl.DateTimeFormat.prototype.resolvedOptions) {
    const OrigDTF = Intl.DateTimeFormat;
    const explicitTZInstances = new WeakSet();
    const trackExplicitTZ = (inst, options) => {
      if (inst && options && typeof options === "object" && options.timeZone !== undefined) {
        explicitTZInstances.add(inst);
      }
      return inst;
    };
    const WrappedDTF = new Proxy(OrigDTF, {
      apply(target, thisArg, argList) {
        return trackExplicitTZ(Reflect.apply(target, thisArg, argList), argList[1]);
      },
      construct(target, argList, newTarget) {
        const nt = newTarget === WrappedDTF ? target : newTarget;
        return trackExplicitTZ(Reflect.construct(target, argList, nt), argList[1]);
      },
    });
    markNative(WrappedDTF, "DateTimeFormat");
    const origResolved = OrigDTF.prototype.resolvedOptions;
    const wrappedResolved = wrapFn(origResolved, (target, thisArg, argList) => {
      const opts = Reflect.apply(target, thisArg, argList);
      if (opts && typeof opts === "object" && !explicitTZInstances.has(thisArg)) {
        opts.timeZone = cfg.timezone;
      }
      return opts;
    }, "resolvedOptions");
    OrigDTF.prototype.resolvedOptions = wrappedResolved;
    try {
      Object.defineProperty(OrigDTF.prototype, "constructor", {
        value: WrappedDTF,
        writable: true,
        configurable: true,
      });
    } catch (_) {}
    try { Intl.DateTimeFormat = WrappedDTF; } catch (_) {}
  }
  try {
    if (window.URL && typeof URL.createObjectURL === "function" && (typeof window.Worker === "function" || typeof window.SharedWorker === "function")) {
      const blobRegistry = new Map();
      const origCreateObjectURL = URL.createObjectURL;
      const origRevokeObjectURL = URL.revokeObjectURL;
      URL.createObjectURL = wrapFn(origCreateObjectURL, (target, thisArg, argList) => {
        const u = Reflect.apply(target, thisArg, argList);
        if (typeof u === "string" && argList[0] instanceof Blob) {
          if (blobRegistry.size >= 64) {
            const firstKey = blobRegistry.keys().next().value;
            if (firstKey !== undefined) blobRegistry.delete(firstKey);
          }
          blobRegistry.set(u, argList[0]);
        }
        return u;
      }, "createObjectURL");
      if (typeof origRevokeObjectURL === "function") {
        URL.revokeObjectURL = wrapFn(origRevokeObjectURL, (target, thisArg, argList) => {
          const k = typeof argList[0] === "string" ? argList[0] : (argList[0] instanceof URL ? argList[0].href : "");
          if (k) blobRegistry.delete(k);
          return Reflect.apply(target, thisArg, argList);
        }, "revokeObjectURL");
      }
      const decodeDataWorkerBlob = (u) => {
        if (typeof u !== "string" || !u.toLowerCase().startsWith("data:")) return null;
        const idx = u.indexOf(",");
        if (idx < 0) return null;
        const meta = u.slice(5, idx).toLowerCase();
        const mime = (meta.split(";")[0] || "").trim();
        if (mime && mime !== "application/javascript" && mime !== "text/javascript" && mime !== "application/ecmascript" && mime !== "text/ecmascript") return null;
        const payload = u.slice(idx + 1);
        if (meta.includes(";base64")) {
          const bin = atob(payload);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
          return new Blob([bytes], { type: "application/javascript" });
        }
        return new Blob([decodeURIComponent(payload)], { type: "application/javascript" });
      };
      const wrapWorkerCtor = (OrigCtor, ctorName) => {
        const Wrapped = new Proxy(OrigCtor, {
          construct(target, argList, newTarget) {
            try {
              const spec = argList[0];
              const opts = argList[1];
              const isMod = !!(opts && typeof opts === "object" && opts.type === "module");
              const urlStr = typeof spec === "string" ? spec : (spec instanceof URL ? spec.href : "");
              const origBlob = (urlStr && blobRegistry.has(urlStr)) ? blobRegistry.get(urlStr) : decodeDataWorkerBlob(urlStr);
              if (origBlob) {
                const toRevoke = [];
                const innerOrigUrl = origCreateObjectURL.call(URL, origBlob);
                toRevoke.push(innerOrigUrl);
                let wrapperCode;
                if (isMod) {
                  const patchUrl = origCreateObjectURL.call(URL, new Blob([workerPatch], { type: "application/javascript" }));
                  toRevoke.push(patchUrl);
                  wrapperCode = "import " + JSON.stringify(patchUrl) + ";\nimport " + JSON.stringify(innerOrigUrl) + ";\n";
                } else {
                  wrapperCode = workerPatch + "\n;importScripts(" + JSON.stringify(innerOrigUrl) + ");\n";
                }
                const patchedBlob = new Blob([wrapperCode], { type: "application/javascript" });
                const patchedURL = origCreateObjectURL.call(URL, patchedBlob);
                toRevoke.push(patchedURL);
                const nextArgs = [patchedURL, ...argList.slice(1)];
                const workerInst = Reflect.construct(target, nextArgs, newTarget === Wrapped ? target : newTarget);
                try { setTimeout(() => { for (const u of toRevoke) { try { origRevokeObjectURL && origRevokeObjectURL.call(URL, u); } catch (_) {} } }, 60000); } catch (_) {}
                return workerInst;
              }
            } catch (_) {}
            return Reflect.construct(target, argList, newTarget === Wrapped ? target : newTarget);
          },
        });
        markNative(Wrapped, ctorName);
        return Wrapped;
      };
      if (typeof window.Worker === "function") window.Worker = wrapWorkerCtor(window.Worker, "Worker");
      if (typeof window.SharedWorker === "function") window.SharedWorker = wrapWorkerCtor(window.SharedWorker, "SharedWorker");
    }
  } catch (_) {}
})();
`, string(cfgBytes), string(bridgeKeyJSON), string(workerScriptJSON))
	return script, nil
}

// EnsureFingerprintExtension writes an isolated Chromium MV3 extension into extDir that
// injects deterministic anti-detect fingerprint protections at document_start in MAIN world.
func EnsureFingerprintExtension(extDir string, fp DeviceFingerprint) error {
	if strings.TrimSpace(extDir) == "" {
		return errors.New("launcher: fingerprint extension directory is required")
	}
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		return fmt.Errorf("create fingerprint extension dir: %w", err)
	}

	manifest := map[string]any{
		"manifest_version": 3,
		"name":             "Relay Fingerprint Shield",
		"version":          "1.0.0",
		"description":      "Isolated deterministic anti-detect fingerprint guard for Relay browser sessions.",
		"content_scripts": []map[string]any{
			{
				"matches":                  []string{"https://*/*", "http://*/*"},
				"js":                       []string{"fingerprint.js"},
				"run_at":                   "document_start",
				"world":                    "MAIN",
				"all_frames":               true,
				"match_about_blank":        true,
				"match_origin_as_fallback": true,
			},
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicWriteFile(filepath.Join(extDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		return err
	}

	script, err := BuildFingerprintInitScript(fp)
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(extDir, "fingerprint.js"), []byte(script), 0o600)
}

// DiscoverAdsPowerBinary locates locally installed AdsPower Global without invoking it.
func DiscoverAdsPowerBinary() string {
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		for _, root := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA")} {
			root = strings.TrimSpace(root)
			if root == "" {
				continue
			}
			candidates = append(candidates,
				filepath.Join(root, "AdsPower Global", "AdsPower Global.exe"),
				filepath.Join(root, "AdsPower", "AdsPower.exe"),
			)
		}
	case "darwin":
		candidates = append(candidates, "/Applications/AdsPower Global.app", "/Applications/AdsPower.app")
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates, filepath.Join(home, "Applications", "AdsPower Global.app"))
		}
	default:
		candidates = append(candidates, "/usr/bin/adspower_global", "/opt/AdsPower Global/adspower_global")
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func validateLoopbackAdsPowerURL(raw string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		s = DefaultAdsPowerAPIURL
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("AdsPower Local API 地址无效")
	}
	host := strings.ToLower(strings.Trim(u.Hostname(), "[]"))
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return "", errors.New("AdsPower Local API 仅允许本机回环地址（127.0.0.1 / localhost）")
	}
	return s, nil
}

func newLoopbackHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       timeout,
		Transport: &http.Transport{
			Proxy: nil, // Never route loopback AdsPower Local API calls through Clash/system proxy.
			DialContext: (&net.Dialer{
				Timeout: 2 * time.Second,
			}).DialContext,
		},
	}
}

// ProbeAdsPowerLocalAPI checks local AdsPower installation & Local API availability.
func ProbeAdsPowerLocalAPI(ctx context.Context, rawAPIURL string) AdsPowerStatus {
	st := AdsPowerStatus{
		BinaryPath: DiscoverAdsPowerBinary(),
		APIURL:     DefaultAdsPowerAPIURL,
	}
	base, err := validateLoopbackAdsPowerURL(rawAPIURL)
	if err != nil {
		return st
	}
	st.APIURL = base

	probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, base+"/status", nil)
	if err != nil {
		return st
	}
	if apiKey := strings.TrimSpace(os.Getenv("ADS_API_KEY")); apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := newLoopbackHTTPClient(2 * time.Second).Do(req)
	if err != nil {
		return st
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var doc struct {
		Code int `json:"code"`
	}
	if resp.StatusCode == http.StatusOK && json.Unmarshal(body, &doc) == nil && doc.Code == 0 {
		st.APIReady = true
	}
	return st
}

// DetectFingerprintBrowser returns a display summary of the available fingerprint browser runtime.
func DetectFingerprintBrowser(c config.SubAppConfig) string {
	if adsBin := DiscoverAdsPowerBinary(); adsBin != "" && strings.EqualFold(strings.TrimSpace(c.FingerprintEngine), "adspower") {
		return adsBin
	}
	if p := strings.TrimSpace(c.BrowserPath); p != "" && config.ValidateAppPath(p, "web") == nil {
		return p
	}
	if p, err := DiscoverChromiumBrowser(""); err == nil && p != "" {
		return p
	}
	return DiscoverAdsPowerBinary()
}

func normalizeFingerprintStartURL(raw string, b *config.Binding) string {
	s := strings.TrimSpace(raw)
	switch s {
	case "https://chatgpt.com", "https://chatgpt.com/", managedChatGPTWebURL:
		return managedChatGPTWebURL
	case "https://claude.ai", "https://claude.ai/new":
		return s
	}
	if b != nil && b.ClaudeBindingActive {
		return "https://claude.ai"
	}
	if b != nil && b.PlanType != "" {
		return managedChatGPTWebURL
	}
	return DefaultFingerprintSiteURL
}

func resolveLocalProxyHostPort(proxyURL, startURL string, b *config.Binding) (string, string, string) {
	px := strings.TrimSpace(proxyURL)
	if px == "" && b != nil {
		bCopy := *b
		bCopy.FillDefaults()
		chosen := bCopy.DaemonProxyAddr
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(startURL)), "https://claude.ai") && strings.TrimSpace(bCopy.ClaudeProxyAddr) != "" {
			chosen = strings.TrimSpace(bCopy.ClaudeProxyAddr)
		}
		px = "http://" + chosen
	}
	if u, err := url.Parse(px); err == nil && u.Hostname() != "" {
		port := u.Port()
		if port == "" {
			port = "19821"
		}
		return px, u.Hostname(), port
	}
	return "http://127.0.0.1:19821", "127.0.0.1", "19821"
}

type adsPowerProfileState struct {
	ProfileID string `json:"profile_id"`
	ProxyHost string `json:"proxy_host"`
	ProxyPort string `json:"proxy_port"`
}

func adsPowerAPICall(ctx context.Context, client *http.Client, baseURL, apiKey, method, path string, payload any) (map[string]any, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(rawResp, &doc); err != nil {
		return nil, fmt.Errorf("AdsPower Local API returned invalid JSON (HTTP %d)", resp.StatusCode)
	}
	if codeF, ok := doc["code"].(float64); !ok || int(codeF) != 0 {
		msg, _ := doc["msg"].(string)
		if msg == "" {
			msg = fmt.Sprintf("AdsPower API error code %v", doc["code"])
		}
		return doc, errors.New(msg)
	}
	return doc, nil
}

// LaunchAdsPowerManagedBrowser creates or reuses a Relay-managed AdsPower profile wired to
// the local daemon proxy and opens it via the AdsPower Local API.
func LaunchAdsPowerManagedBrowser(ctx context.Context, opts FingerprintBrowserLaunchOptions) (*FingerprintBrowserLaunch, error) {
	if opts.Binding == nil {
		return nil, errors.New("launcher: binding is required to launch AdsPower browser")
	}
	baseURL, err := validateLoopbackAdsPowerURL(opts.AdsPowerAPIURL)
	if err != nil {
		return nil, err
	}
	apiKey := strings.TrimSpace(opts.AdsPowerAPIKey)
	if apiKey == "" {
		apiKey = strings.TrimSpace(os.Getenv("ADS_API_KEY"))
	}
	profileDir := strings.TrimSpace(opts.ProfileDir)
	if profileDir == "" {
		if strings.TrimSpace(opts.Paths.Home) == "" {
			return nil, errors.New("launcher: relay home path is required for fingerprint browser profile")
		}
		profileDir = opts.Paths.FingerprintBrowserProfileDir()
	}
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		return nil, err
	}

	startURL := normalizeFingerprintStartURL(opts.StartURL, opts.Binding)
	resolvedProxyURL, proxyHost, proxyPort := resolveLocalProxyHostPort(opts.ProxyURL, startURL, opts.Binding)
	fp := GenerateDeviceFingerprint(opts.Binding, opts.Timezone)
	client := newLoopbackHTTPClient(15 * time.Second)

	if _, err := adsPowerAPICall(ctx, client, baseURL, apiKey, http.MethodGet, "/status", nil); err != nil {
		return nil, fmt.Errorf("AdsPower Local API 未就绪（请先启动 AdsPower 并开启 Local API）：%w", err)
	}

	statePath := filepath.Join(profileDir, "adspower-profile.json")
	profileID := strings.TrimSpace(opts.AdsPowerProfileID)
	if profileID == "" {
		if raw, rerr := os.ReadFile(statePath); rerr == nil {
			var st adsPowerProfileState
			if json.Unmarshal(raw, &st) == nil && strings.TrimSpace(st.ProfileID) != "" {
				profileID = strings.TrimSpace(st.ProfileID)
			}
		}
	}

	adsCores := "8"
	switch fp.HardwareConcurrency {
	case 2, 4, 6, 8, 16, 32:
		adsCores = fmt.Sprintf("%d", fp.HardwareConcurrency)
	}
	adsMem := "8"
	if fp.DeviceMemory <= 4 {
		adsMem = "4"
	}
	userProxyCfg := map[string]any{
		"proxy_soft": "other",
		"proxy_type": "http",
		"proxy_host": proxyHost,
		"proxy_port": proxyPort,
	}
	// Explicitly disable IP-based timezone/language detection (automatic_timezone="0",
	// language_switch="0", page_language_switch="0") because 127.0.0.1:19821 routes
	// non-managed IP-geo hosts direct; otherwise AdsPower would adopt host IP timezone/zh-CN.
	fpCfg := map[string]any{
		"automatic_timezone":   "0",
		"timezone":             fp.Timezone,
		"language_switch":      "0",
		"language":             fp.Languages,
		"page_language_switch": "0",
		"page_language":        fp.Locale,
		"webrtc":               "disabled",
		"screen_resolution":    fmt.Sprintf("%d_%d", fp.ScreenWidth, fp.ScreenHeight),
		"hardware_concurrency": adsCores,
		"device_memory":        adsMem,
		"canvas":               "1",
		"webgl_image":          "1",
		"audio":                "1",
	}

	if profileID != "" {
		// Ensure existing managed profile still points at current local daemon proxy, start URL, and fingerprint.
		_, uerr := adsPowerAPICall(ctx, client, baseURL, apiKey, http.MethodPost, "/api/v1/user/update", map[string]any{
			"user_id":            profileID,
			"open_urls":          []string{startURL},
			"user_proxy_config":  userProxyCfg,
			"fingerprint_config": fpCfg,
		})
		if uerr != nil {
			if strings.TrimSpace(opts.AdsPowerProfileID) != "" {
				return nil, fmt.Errorf("更新指定 AdsPower 环境（%s）代理与指纹配置失败：%w", profileID, uerr)
			}
			// Cached auto-managed profile was deleted in AdsPower; recreate cleanly.
			profileID = ""
		}
	}

	if profileID == "" {
		doc, cerr := adsPowerAPICall(ctx, client, baseURL, apiKey, http.MethodPost, "/api/v1/user/create", map[string]any{
			"name":               "Relay-" + fp.ProfileHash,
			"group_id":           "0",
			"open_urls":          []string{startURL},
			"user_proxy_config":  userProxyCfg,
			"fingerprint_config": fpCfg,
		})
		if cerr != nil {
			return nil, fmt.Errorf("创建 AdsPower 指纹环境失败：%w", cerr)
		}
		dataObj, _ := doc["data"].(map[string]any)
		profileID, _ = dataObj["id"].(string)
		profileID = strings.TrimSpace(profileID)
		if profileID == "" {
			return nil, errors.New("AdsPower 未返回环境 ID")
		}
		if rawState, merr := json.MarshalIndent(adsPowerProfileState{
			ProfileID: profileID,
			ProxyHost: proxyHost,
			ProxyPort: proxyPort,
		}, "", "  "); merr == nil {
			_ = atomicWriteFile(statePath, rawState, 0o600)
		}
	}

	launchArgsJSON, _ := json.Marshal([]string{
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1",
		"--disable-quic",
		"--disable-features=AsyncDns,DnsOverHttps",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
	})
	// Note: in AdsPower Local API v1, open_tabs=0 opens configured open_urls (open_tabs=1 suppresses them).
	startPath := fmt.Sprintf(
		"/api/v1/browser/start?user_id=%s&open_tabs=0&ip_tab=0&cdp_mask=1&launch_args=%s",
		url.QueryEscape(profileID),
		url.QueryEscape(string(launchArgsJSON)),
	)
	if _, err := adsPowerAPICall(ctx, client, baseURL, apiKey, http.MethodGet, startPath, nil); err != nil {
		return nil, fmt.Errorf("启动 AdsPower 指纹浏览器失败：%w", err)
	}

	return &FingerprintBrowserLaunch{
		Engine:          "adspower",
		Description:     "AdsPower (" + profileID + ")",
		StartURL:        startURL,
		ProxyURL:        resolvedProxyURL,
		ProfileDir:      profileDir,
		AdsPowerProfile: profileID,
		Fingerprint:     fp,
	}, nil
}

// PrepareFingerprintBrowserLaunch prepares an isolated anti-detect Chromium fingerprint browser
// with deterministic MV3 fingerprint shielding, remote DNS enforcement, WebRTC/QUIC leak guards,
// local daemon proxy wiring, and isolated profile directory.
func PrepareFingerprintBrowserLaunch(opts FingerprintBrowserLaunchOptions) (*FingerprintBrowserLaunch, error) {
	if opts.Binding == nil {
		return nil, errors.New("launcher: binding is required to launch fingerprint browser")
	}
	browserBin, err := DiscoverChromiumBrowser(opts.ExplicitBrowser)
	if err != nil {
		return nil, err
	}
	profileDir := strings.TrimSpace(opts.ProfileDir)
	if profileDir == "" {
		if strings.TrimSpace(opts.Paths.Home) == "" {
			return nil, errors.New("launcher: relay home path is required for fingerprint browser profile")
		}
		profileDir = opts.Paths.FingerprintBrowserProfileDir()
	}
	userDataDir := filepath.Join(profileDir, "user-data")
	extDir := filepath.Join(profileDir, "fp-ext")
	for _, d := range []string{profileDir, userDataDir, extDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create fingerprint browser directory %s: %w", d, err)
		}
	}

	fp := GenerateDeviceFingerprint(opts.Binding, opts.Timezone)
	if err := EnsureFingerprintExtension(extDir, fp); err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(profileDir, "fingerprint.json")
	if rawFP, merr := json.MarshalIndent(fp, "", "  "); merr == nil {
		_ = atomicWriteFile(cfgPath, rawFP, 0o600)
	}

	startURL := normalizeFingerprintStartURL(opts.StartURL, opts.Binding)
	proxyURL, _, _ := resolveLocalProxyHostPort(opts.ProxyURL, startURL, opts.Binding)
	initialNavURL := startURL
	existingCDP := false
	if !opts.DisableCDPGuard {
		if probeLiveDevToolsActivePort(userDataDir) {
			// An isolated Relay fingerprint browser instance is already running with an active CDP guard;
			// preserve DevToolsActivePort and open startURL directly as a new tab in that instance.
			existingCDP = true
		} else {
			// Remove stale DevToolsActivePort so our CDP guard always attaches to the newly spawned browser.
			_ = os.Remove(filepath.Join(userDataDir, "DevToolsActivePort"))
			initialNavURL = "about:blank"
		}
	}

	args := []string{
		"--user-data-dir=" + userDataDir,
		"--load-extension=" + extDir,
		"--proxy-server=" + proxyURL,
		"--proxy-bypass-list=localhost;127.0.0.1;::1",
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1",
		"--disable-features=AsyncDns,DnsOverHttps",
		"--disable-quic",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--enforce-webrtc-ip-permission-check",
		"--disable-blink-features=AutomationControlled",
		"--lang=" + fp.Locale,
		fmt.Sprintf("--window-size=%d,%d", min(fp.ScreenWidth, 1440), min(fp.ScreenHeight, 900)),
		"--no-first-run",
		"--no-default-browser-check",
	}
	if !opts.DisableCDPGuard && !existingCDP {
		args = append(args, fmt.Sprintf("--remote-debugging-port=%d", max(0, opts.CDPPort)))
	}
	args = append(args, initialNavURL)

	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" && strings.HasSuffix(strings.ToLower(browserBin), ".app") {
		if exe := resolveDarwinAppExecutable(browserBin); exe != "" {
			cmd = exec.Command(exe, args...)
		} else {
			cmd = exec.Command("/usr/bin/open", append([]string{"-a", browserBin, "--args"}, args...)...)
		}
	} else {
		cmd = exec.Command(browserBin, args...)
	}
	cmd.Env = buildDesktopEnv(nativeEnvironment(os.Environ()), DesktopLaunchOptions{
		Target:          TargetWebApp,
		ProxyURL:        proxyURL,
		TransparentMode: false,
		Bundles:         opts.Bundles,
		Paths:           opts.Paths,
		Binding:         opts.Binding,
	})
	if fp.Timezone != "" {
		cmd.Env = append(cmd.Env, "TZ="+fp.Timezone)
	}

	return &FingerprintBrowserLaunch{
		Engine:       "chromium",
		Cmd:          cmd,
		Description:  browserBin,
		StartURL:     startURL,
		ProxyURL:     proxyURL,
		ProfileDir:   profileDir,
		UserDataDir:  userDataDir,
		ExtensionDir: extDir,
		ConfigPath:   cfgPath,
		CDPPort:      opts.CDPPort,
		Fingerprint:  fp,
		existingCDP:  existingCDP,
	}, nil
}

// LaunchFingerprintBrowser launches either AdsPower (when engine=="adspower", or engine=="auto"
// and AdsPower Local API is currently running) or the built-in isolated anti-detect Chromium
// fingerprint browser.
func LaunchFingerprintBrowser(ctx context.Context, opts FingerprintBrowserLaunchOptions) (*FingerprintBrowserLaunch, error) {
	engine := strings.ToLower(strings.TrimSpace(opts.Engine))
	if engine == "" {
		engine = "auto"
	}
	if engine == "adspower" {
		return LaunchAdsPowerManagedBrowser(ctx, opts)
	}
	if engine == "auto" {
		st := ProbeAdsPowerLocalAPI(ctx, opts.AdsPowerAPIURL)
		if st.APIReady {
			if launched, err := LaunchAdsPowerManagedBrowser(ctx, opts); err == nil {
				return launched, nil
			}
		}
	}
	launch, err := PrepareFingerprintBrowserLaunch(opts)
	if err != nil {
		return nil, err
	}
	spawnCDPGuard := func(openNewTab bool) {
		if opts.InProcessCDPGuard {
			go func() {
				_ = RunFingerprintCDPGuardWithOptions(context.Background(), launch.UserDataDir, launch.CDPPort, launch.Fingerprint, launch.StartURL, openNewTab)
			}()
		} else if clientBin := strings.TrimSpace(opts.ClientBin); clientBin != "" && launch.ConfigPath != "" {
			guardArgs := []string{
				"_fp-cdp-guard",
				"--user-data-dir", launch.UserDataDir,
				"--fp-file", launch.ConfigPath,
				"--start-url", launch.StartURL,
			}
			if launch.CDPPort > 0 {
				guardArgs = append(guardArgs, "--cdp-port", fmt.Sprintf("%d", launch.CDPPort))
			}
			if openNewTab {
				guardArgs = append(guardArgs, "--open-new-tab")
			}
			guardCmd := exec.Command(clientBin, guardArgs...)
			guardCmd.Stdin = nil
			guardCmd.Stdout = nil
			guardCmd.Stderr = nil
			hideLauncherChildWindow(guardCmd)
			_ = startSubAppProcess(guardCmd)
		}
	}

	if !opts.DisableCDPGuard && launch.existingCDP {
		if !isFingerprintCDPGuardAlive(launch.UserDataDir) {
			// Running fingerprint browser lost its CDP guard (e.g. guard crashed or daemon restarted):
			// re-attach a fresh guard FIRST and let it create & navigate a new shielded tab via CDP,
			// avoiding any race window where a new tab loads without fingerprint shields.
			spawnCDPGuard(true)
			return launch, nil
		}
	}
	if err := startSubAppProcess(launch.Cmd); err != nil {
		return nil, err
	}
	if !opts.DisableCDPGuard && !launch.existingCDP {
		spawnCDPGuard(false)
	}
	return launch, nil
}
