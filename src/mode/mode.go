package mode

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/casapps/casspeed/src/config"
)

// AppMode represents the configured application operating mode.
type AppMode int

const (
	AppModeProduction AppMode = iota
	AppModeDevelopment
	AppModeDebug
)

func (m AppMode) String() string {
	switch m {
	case AppModeDevelopment:
		return "development"
	case AppModeDebug:
		return "debug"
	default:
		return "production"
	}
}

// State represents the application's operational state
type State struct {
	Mode  AppMode
	Debug bool
}

// Detect determines mode and debug from CLI flags and environment
// Priority: CLI flag > Environment variable > Default
func Detect(modeFlag, debugFlag string) (*State, error) {
	state := &State{
		Mode:  AppModeProduction,
		Debug: false, // Default
	}

	// Determine mode
	mode := modeFlag
	if mode == "" {
		mode = os.Getenv("MODE")
	}
	if mode == "" {
		mode = "production" // Default
	}

	// Normalize mode (support shortcuts)
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "prod", "production":
		state.Mode = AppModeProduction
	case "dev", "devel", "development":
		state.Mode = AppModeDevelopment
	case "debug":
		state.Mode = AppModeDebug
		state.Debug = true
	default:
		return nil, fmt.Errorf("invalid mode: %s (must be 'production', 'development', or 'debug')", mode)
	}

	// Determine debug
	if debugFlag != "" {
		debug, err := config.ParseBool(debugFlag, false)
		if err != nil {
			return nil, fmt.Errorf("invalid debug flag: %w", err)
		}
		state.Debug = debug
	} else {
		debugEnv := os.Getenv("DEBUG")
		if debugEnv != "" {
			debug, err := config.ParseBool(debugEnv, false)
			if err != nil {
				return nil, fmt.Errorf("invalid DEBUG environment variable: %w", err)
			}
			state.Debug = debug
		}
	}

	// Apply runtime profiling rates based on debug flag (PART 6)
	if state.Debug {
		runtime.SetBlockProfileRate(1)
		runtime.SetMutexProfileFraction(1)
	} else {
		runtime.SetBlockProfileRate(0)
		runtime.SetMutexProfileFraction(0)
	}

	return state, nil
}

// GetAppModeString returns the configured mode and its independent debug flag.
func (s *State) GetAppModeString() string {
	modeStr := s.Mode.String()
	if s.Debug {
		return fmt.Sprintf("%s [debugging]", modeStr)
	}
	return modeStr
}

// IsAppModeProd reports whether the application is in production mode.
func (s *State) IsAppModeProd() bool {
	return s.Mode == AppModeProduction
}

// IsAppModeDev reports whether development behavior applies, including debug mode.
func (s *State) IsAppModeDev() bool {
	return s.Mode == AppModeDevelopment || s.Mode == AppModeDebug
}

// IsAppModeDebug reports whether the configured operating mode is debug.
func (s *State) IsAppModeDebug() bool {
	return s.Mode == AppModeDebug
}

// IsDebugEnabled reports whether debug behavior is explicitly enabled.
func (s *State) IsDebugEnabled() bool {
	return s.Debug
}

// LogLevel returns appropriate log level for the mode
func (s *State) LogLevel() string {
	if s.Debug {
		return "trace" // Most verbose
	}
	if s.IsAppModeDev() {
		return "debug"
	}
	return "info"
}

// ShouldCacheTemplates returns true if templates should be cached
func (s *State) ShouldCacheTemplates() bool {
	return s.IsAppModeProd() && !s.Debug
}

// ShouldCacheStatic returns true if static files should be cached
func (s *State) ShouldCacheStatic() bool {
	return s.IsAppModeProd() && !s.Debug
}

// ShouldEnforceRateLimit returns true if rate limiting should be enforced
func (s *State) ShouldEnforceRateLimit() bool {
	return true
}

// ShouldShowStackTraces returns true if stack traces should be shown in errors
func (s *State) ShouldShowStackTraces() bool {
	return s.IsAppModeDev() || s.Debug
}

// ShouldEnableDebugEndpoints returns true if /debug/* endpoints should be enabled
func (s *State) ShouldEnableDebugEndpoints() bool {
	return s.Debug
}

// ShouldEnablePprof returns true if pprof endpoints should be enabled
func (s *State) ShouldEnablePprof() bool {
	return s.Debug
}

// ShouldVerboseLog returns true for verbose request logging
func (s *State) ShouldVerboseLog() bool {
	return s.IsAppModeDev() || s.Debug
}

// GetConsoleIcon returns appropriate emoji for console output
func (s *State) GetConsoleIcon() string {
	if s.Debug {
		if s.IsAppModeProd() {
			return "🔒🔧" // Production + Debug (unusual)
		}
		return "🔧" // Development + Debug
	}
	if s.IsAppModeProd() {
		return "🔒" // Production
	}
	return "💻" // Development
}

// PrintStartupMessage prints mode information to console
func (s *State) PrintStartupMessage() {
	icon := s.GetConsoleIcon()
	fmt.Printf("%s Running in mode: %s\n", icon, s.GetAppModeString())

	if s.Debug {
		fmt.Println("⚠️  DEBUG MODE ENABLED:")
		fmt.Println("   - Debug endpoints: /debug/*")
		fmt.Println("   - Profiling: /debug/pprof/*")
		fmt.Println("   - Metrics: /debug/vars")
		fmt.Println("   - Verbose logging enabled")
		if s.IsAppModeProd() {
			fmt.Println("   ⚠️  WARNING: Debug enabled in production!")
		}
	}
}
