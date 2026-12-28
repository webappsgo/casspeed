package mode

import (
	"strings"
	"testing"
)

// ---- Detect() tests ------------------------------------------------------

func TestDetect_DefaultsToProduction(t *testing.T) {
	// No flags, no env → production, no debug.
	t.Setenv("MODE", "")
	t.Setenv("DEBUG", "")

	state, err := Detect("", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.Mode != AppModeProduction {
		t.Errorf("AppMode = %q, want production", state.Mode)
	}
	if state.Debug {
		t.Error("Debug should default to false")
	}
}

func TestDetect_FlagOverridesEnv(t *testing.T) {
	// ENV says development; flag says production — flag wins.
	t.Setenv("MODE", "development")

	state, err := Detect("production", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.Mode != AppModeProduction {
		t.Errorf("AppMode = %q, want production (flag wins over env)", state.Mode)
	}
}

func TestDetect_EnvFallback(t *testing.T) {
	// No flag; ENV = development.
	t.Setenv("MODE", "development")

	state, err := Detect("", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.Mode != AppModeDevelopment {
		t.Errorf("AppMode = %q, want development (from env)", state.Mode)
	}
}

func TestDetect_ModeAliases(t *testing.T) {
	cases := []struct {
		input string
		want  AppMode
	}{
		{"prod", AppModeProduction},
		{"production", AppModeProduction},
		{"PRODUCTION", AppModeProduction},
		{"dev", AppModeDevelopment},
		{"devel", AppModeDevelopment},
		{"development", AppModeDevelopment},
		{"DEVELOPMENT", AppModeDevelopment},
		{"debug", AppModeDebug},
		{"  prod  ", AppModeProduction},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			t.Setenv("MODE", "")
			state, err := Detect(tc.input, "")
			if err != nil {
				t.Fatalf("Detect(%q) unexpected error: %v", tc.input, err)
			}
			if state.Mode != tc.want {
				t.Errorf("Detect(%q).AppMode = %q, want %q", tc.input, state.Mode, tc.want)
			}
		})
	}
}

func TestDetect_DebugModeDefaultsDebugOnAndAllowsOverride(t *testing.T) {
	t.Setenv("MODE", "")
	t.Setenv("DEBUG", "")
	_, err := Detect("", "")
	if err != nil {
		t.Fatalf("Detect(default) unexpected error: %v", err)
	}
	t.Setenv("MODE", "debug")
	state, err := Detect("", "")
	if err != nil {
		t.Fatalf("Detect(MODE=debug) unexpected error: %v", err)
	}
	if state.Mode != AppModeDebug || !state.Debug {
		t.Fatalf("Detect(MODE=debug) = (%q, %t), want (debug, true)", state.Mode, state.Debug)
	}
	t.Setenv("DEBUG", "false")
	state, err = Detect("", "")
	if err != nil {
		t.Fatalf("Detect(MODE=debug, DEBUG=false) unexpected error: %v", err)
	}
	if state.Mode != AppModeDebug || state.Debug {
		t.Fatalf("Detect(MODE=debug, DEBUG=false) = (%q, %t), want (debug, false)", state.Mode, state.Debug)
	}
}

func TestDetect_ExplicitDebugFlagFalseOverridesDebugModeDefault(t *testing.T) {
	t.Setenv("MODE", "")
	t.Setenv("DEBUG", "")
	state, err := Detect("debug", "false")
	if err != nil {
		t.Fatal(err)
	}
	if state.Mode != AppModeDebug || state.IsDebugEnabled() {
		t.Fatalf("Detect(debug, false) = (%s, %t), want debug mode with debug disabled", state.Mode, state.Debug)
	}
}

func TestDetect_InvalidModeReturnsError(t *testing.T) {
	t.Setenv("MODE", "")
	_, err := Detect("staging", "")
	if err == nil {
		t.Error("expected error for invalid mode 'staging'")
	}
}

func TestDetect_InvalidEnvModeReturnsError(t *testing.T) {
	t.Setenv("MODE", "banana")
	_, err := Detect("", "")
	if err == nil {
		t.Error("expected error for invalid MODE env var")
	}
}

func TestDetect_DebugFlagTrue(t *testing.T) {
	t.Setenv("DEBUG", "")
	state, err := Detect("production", "true")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !state.Debug {
		t.Error("Debug should be true when flag is 'true'")
	}
}

func TestDetect_DebugFlagFalse(t *testing.T) {
	t.Setenv("DEBUG", "true")
	// Explicit flag=false overrides env.
	state, err := Detect("production", "false")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if state.Debug {
		t.Error("Debug should be false when flag is 'false'")
	}
}

func TestDetect_DebugFromEnv(t *testing.T) {
	t.Setenv("DEBUG", "1")
	state, err := Detect("production", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !state.Debug {
		t.Error("Debug should be true from DEBUG=1 env var")
	}
}

func TestDetect_InvalidDebugFlagKeepsDefault(t *testing.T) {
	state, err := Detect("production", "maybe")
	if err != nil {
		t.Fatalf("invalid debug flag should not fail detection: %v", err)
	}
	if state.Debug {
		t.Fatal("invalid debug flag changed the default debug value")
	}
}

func TestDetect_InvalidDebugEnvKeepsDefault(t *testing.T) {
	t.Setenv("DEBUG", "certainly")
	state, err := Detect("production", "")
	if err != nil {
		t.Fatalf("invalid DEBUG should not fail detection: %v", err)
	}
	if state.Debug {
		t.Fatal("invalid DEBUG changed the default debug value")
	}
}

// ---- State method tests --------------------------------------------------

func TestState_IsAppModeProd(t *testing.T) {
	s := &State{Mode: AppModeProduction}
	if !s.IsAppModeProd() {
		t.Error("IsAppModeProd() should be true")
	}
	if s.IsAppModeDev() {
		t.Error("IsAppModeDev() should be false in production")
	}
}

func TestState_IsAppModeDev(t *testing.T) {
	s := &State{Mode: AppModeDevelopment}
	if s.IsAppModeProd() {
		t.Error("IsAppModeProd() should be false in development")
	}
	if !s.IsAppModeDev() {
		t.Error("IsAppModeDev() should be true")
	}
	debugMode := &State{Mode: AppModeDebug}
	if !debugMode.IsAppModeDev() {
		t.Error("IsAppModeDev() should be true in debug mode")
	}
}

func TestAppModeString(t *testing.T) {
	for _, test := range []struct {
		mode AppMode
		want string
	}{
		{AppModeProduction, "production"},
		{AppModeDevelopment, "development"},
		{AppModeDebug, "debug"},
	} {
		if got := test.mode.String(); got != test.want {
			t.Errorf("AppMode(%d).String() = %q, want %q", test.mode, got, test.want)
		}
	}
}

func TestState_IsDebugEnabled(t *testing.T) {
	s := &State{Mode: AppModeProduction, Debug: true}
	if !s.IsDebugEnabled() {
		t.Error("IsDebugEnabled() should be true when Debug=true")
	}
	s.Debug = false
	if s.IsDebugEnabled() {
		t.Error("IsDebugEnabled() should be false when Debug=false")
	}
}

func TestState_GetAppModeString(t *testing.T) {
	prod := &State{Mode: AppModeProduction, Debug: false}
	if prod.GetAppModeString() != "production" {
		t.Errorf("String() = %q, want 'production'", prod.GetAppModeString())
	}

	prodDebug := &State{Mode: AppModeProduction, Debug: true}
	if !strings.Contains(prodDebug.GetAppModeString(), "production") || !strings.Contains(prodDebug.GetAppModeString(), "debugging") {
		t.Errorf("String() with debug = %q, want to contain 'production' and 'debugging'", prodDebug.GetAppModeString())
	}

	dev := &State{Mode: AppModeDevelopment, Debug: false}
	if dev.GetAppModeString() != "development" {
		t.Errorf("String() = %q, want 'development'", dev.GetAppModeString())
	}
}

func TestState_LogLevel(t *testing.T) {
	cases := []struct {
		mode  AppMode
		debug bool
		want  string
	}{
		{AppModeProduction, false, "info"},
		{AppModeDevelopment, false, "debug"},
		{AppModeProduction, true, "trace"},
		{AppModeDevelopment, true, "trace"},
		{AppModeDebug, false, "debug"},
		{AppModeDebug, true, "trace"},
	}
	for _, tc := range cases {
		s := &State{Mode: tc.mode, Debug: tc.debug}
		if got := s.LogLevel(); got != tc.want {
			t.Errorf("LogLevel(mode=%s,debug=%v) = %q, want %q", tc.mode, tc.debug, got, tc.want)
		}
	}
}

func TestState_ShouldCacheTemplates(t *testing.T) {
	cases := []struct {
		mode  AppMode
		debug bool
		want  bool
	}{
		{AppModeProduction, false, true},
		{AppModeProduction, true, false},
		{AppModeDevelopment, false, false},
		{AppModeDevelopment, true, false},
		{AppModeDebug, false, false},
		{AppModeDebug, true, false},
	}
	for _, tc := range cases {
		s := &State{Mode: tc.mode, Debug: tc.debug}
		if got := s.ShouldCacheTemplates(); got != tc.want {
			t.Errorf("ShouldCacheTemplates(mode=%s,debug=%v) = %v, want %v", tc.mode, tc.debug, got, tc.want)
		}
	}
}

func TestState_ShouldCacheStatic(t *testing.T) {
	prod := &State{Mode: AppModeProduction, Debug: false}
	if !prod.ShouldCacheStatic() {
		t.Error("production+no-debug should cache static")
	}

	prodDebug := &State{Mode: AppModeProduction, Debug: true}
	if prodDebug.ShouldCacheStatic() {
		t.Error("production+debug should NOT cache static")
	}
}

func TestState_ShouldEnforceRateLimit(t *testing.T) {
	for _, mode := range []AppMode{AppModeProduction, AppModeDevelopment, AppModeDebug} {
		if !(&State{Mode: mode}).ShouldEnforceRateLimit() {
			t.Errorf("%s should enforce rate limits", mode)
		}
	}
}

func TestState_ShouldShowStackTraces(t *testing.T) {
	cases := []struct {
		mode  AppMode
		debug bool
		want  bool
	}{
		{AppModeProduction, false, false},
		{AppModeProduction, true, true},
		{AppModeDevelopment, false, true},
		{AppModeDevelopment, true, true},
		{AppModeDebug, false, true},
		{AppModeDebug, true, true},
	}
	for _, tc := range cases {
		s := &State{Mode: tc.mode, Debug: tc.debug}
		if got := s.ShouldShowStackTraces(); got != tc.want {
			t.Errorf("ShouldShowStackTraces(mode=%s,debug=%v) = %v, want %v", tc.mode, tc.debug, got, tc.want)
		}
	}
}

func TestState_ShouldEnableDebugEndpoints(t *testing.T) {
	noDebug := &State{Mode: AppModeProduction, Debug: false}
	if noDebug.ShouldEnableDebugEndpoints() {
		t.Error("debug endpoints should not be enabled without debug flag")
	}

	withDebug := &State{Mode: AppModeProduction, Debug: true}
	if !withDebug.ShouldEnableDebugEndpoints() {
		t.Error("debug endpoints should be enabled with debug flag")
	}
}

func TestState_ShouldEnablePprof(t *testing.T) {
	s := &State{Mode: AppModeDevelopment, Debug: false}
	if s.ShouldEnablePprof() {
		t.Error("pprof should not be enabled without debug flag")
	}

	s.Debug = true
	if !s.ShouldEnablePprof() {
		t.Error("pprof should be enabled with debug flag")
	}
}

func TestState_ShouldVerboseLog(t *testing.T) {
	prod := &State{Mode: AppModeProduction, Debug: false}
	if prod.ShouldVerboseLog() {
		t.Error("production without debug should not verbose log")
	}

	dev := &State{Mode: AppModeDevelopment, Debug: false}
	if !dev.ShouldVerboseLog() {
		t.Error("development should verbose log")
	}

	debugMode := &State{Mode: AppModeDebug, Debug: false}
	if !debugMode.ShouldVerboseLog() {
		t.Error("debug mode should use verbose logging")
	}

	prodDebug := &State{Mode: AppModeProduction, Debug: true}
	if !prodDebug.ShouldVerboseLog() {
		t.Error("production with debug should verbose log")
	}
}

func TestState_GetConsoleIcon(t *testing.T) {
	cases := []struct {
		mode  AppMode
		debug bool
	}{
		{AppModeProduction, false},
		{AppModeProduction, true},
		{AppModeDevelopment, false},
		{AppModeDevelopment, true},
	}
	for _, tc := range cases {
		s := &State{Mode: tc.mode, Debug: tc.debug}
		icon := s.GetConsoleIcon()
		// Just ensure non-empty; the exact emoji can change without breaking behavior.
		if icon == "" {
			t.Errorf("GetConsoleIcon(mode=%s,debug=%v) returned empty string", tc.mode, tc.debug)
		}
	}
}
