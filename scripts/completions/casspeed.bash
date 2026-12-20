# Bash completion for casspeed

__casspeed() {
    local cur prev opts completion
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    opts="--help --version --status --config --data --log --backup --service --maintenance --update"

    case "${prev}" in
        --config|--data|--log|--backup)
            while IFS= read -r completion; do
                COMPREPLY+=("${completion}")
            done < <(compgen -d -- "${cur}")
            return 0
            ;;
        --service)
            while IFS= read -r completion; do
                COMPREPLY+=("${completion}")
            done < <(compgen -W "install start stop restart uninstall status" -- "${cur}")
            return 0
            ;;
        --maintenance)
            while IFS= read -r completion; do
                COMPREPLY+=("${completion}")
            done < <(compgen -W "backup restore update mode setup setup-token" -- "${cur}")
            return 0
            ;;
        backup)
            if [[ "${COMP_WORDS[COMP_CWORD-2]}" == "--maintenance" ]]; then
                while IFS= read -r completion; do
                    COMPREPLY+=("${completion}")
                done < <(compgen -W "test" -- "${cur}")
                return 0
            fi
            ;;
        test)
            if [[ "${COMP_WORDS[COMP_CWORD-3]}" == "--maintenance" && "${COMP_WORDS[COMP_CWORD-2]}" == "backup" ]]; then
                while IFS= read -r completion; do
                    COMPREPLY+=("${completion}")
                done < <(compgen -f -- "${cur}")
                return 0
            fi
            ;;
        --update)
            while IFS= read -r completion; do
                COMPREPLY+=("${completion}")
            done < <(compgen -W "check yes branch" -- "${cur}")
            return 0
            ;;
    esac

    while IFS= read -r completion; do
        COMPREPLY+=("${completion}")
    done < <(compgen -W "${opts}" -- "${cur}")
    return 0
}

complete -F __casspeed casspeed
