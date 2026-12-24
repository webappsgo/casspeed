#compdef casspeed-cli

_casspeed_cli() {
    local -a opts
    opts=(
        '--help[Show help information]'
        '--version[Show version information]'
        '-h[Show help]'
        '-v[Show version]'
        '--shell[Print shell completions or init command]:action:(completions init)'
        '--debug[Enable debug output]'
        '--color[Color output]:mode:(auto on off)'
        '--lang[Language for output]:code:'
        '--config[CLI config file or profile]:file:_files'
        '--server[Server URL]:url:'
        '--token[API token]:token:'
        '--token-file[Read API token from file]:file:_files'
        '--user[Target a user URL-scoped API resource]:username:'
        '--admin[Server administrator commands]'
        '--format[Output format]:format:(table json plain)'
        '--update[Check for or request a CLI update]:action:(check yes)'
        'test[Run speed test]'
        'health[Show server health]'
        'history[List test history]'
        'share[Create a public share link]:test_id:'
        'login[Save an API token]'
        'api[Call a versioned JSON API route]:method:path:'
        'server[Server administrator configuration]'
        'config[Server configuration]'
        'set[Set a server configuration key]'
    )

    _arguments $opts
}

_casspeed_cli "$@"
