# Bash completion for casspeed-cli

__casspeed_cli() {
    local cur prev opts completion
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    opts="--help --version --server --token --config --admin test health history share login api server config set"

    case "${prev}" in
        --config)
            while IFS= read -r completion; do
                COMPREPLY+=("${completion}")
            done < <(compgen -f -- "${cur}")
            return 0
            ;;
        --server)
            return 0
            ;;
        --token)
            return 0
            ;;
    esac

    while IFS= read -r completion; do
        COMPREPLY+=("${completion}")
    done < <(compgen -W "${opts}" -- "${cur}")
    return 0
}

complete -F __casspeed_cli casspeed-cli
