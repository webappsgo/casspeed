# Bash completion for casspeed-cli

__casspeed_cli() {
  local cur prev opts completion
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD - 1]}"
  opts="-h -v --help --version --shell --debug --color --lang --config --server --token --token-file --user --format --update --admin test health history share login api server config set"

  case "${prev}" in
    --config | --token-file)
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
    --format)
      while IFS= read -r completion; do
        COMPREPLY+=("${completion}")
      done < <(compgen -W "table json plain" -- "${cur}")
      return 0
      ;;
    --color)
      while IFS= read -r completion; do
        COMPREPLY+=("${completion}")
      done < <(compgen -W "auto on off" -- "${cur}")
      return 0
      ;;
    --shell)
      while IFS= read -r completion; do
        COMPREPLY+=("${completion}")
      done < <(compgen -W "completions init" -- "${cur}")
      return 0
      ;;
  esac

  while IFS= read -r completion; do
    COMPREPLY+=("${completion}")
  done < <(compgen -W "${opts}" -- "${cur}")
  return 0
}

complete -F __casspeed_cli casspeed-cli
