# if not running interactively, don't do anything
[[ $- != *i* ]] && return

export EDITOR=nvi
export VISUAL=nvi

export PNPM_HOME="$HOME/.local/share/pnpm"
# Last: ~/scripts/codex wraps this codex.
export PATH="$HOME/scripts:$PATH:$PNPM_HOME/bin"

export PS1='\[\e[31m\][\[\e[33m\]\u\[\e[32m\]@\[\e[34m\]\h \[\e[35m\]\W\[\e[31m\]]\[\e[m\]\$ '

case ${TERM} in
	xterm*|rxvt*|Eterm|aterm|kterm|gnome*|foot*)
		PROMPT_COMMAND=${PROMPT_COMMAND:+$PROMPT_COMMAND; }'printf "\033]0;%s@%s:%s\007" "$USER" "${HOSTNAME%%.*}" "${PWD/#$HOME/\~}"'
		;;
esac

alias nvim="nvi"

# the host has no shell access other than infra
alias i="infra ${HOSTNAME%%.*}"
alias hx="infra ${HOSTNAME%%.*} exec --"

[ -f /etc/alpine-release ] && alias clean-cache="sudo apk cache clean && pnpm store prune"
[ -f /etc/arch-release ] && alias yay="ya" clean-cache="ya -Yc --noconfirm && ya -Scc --noconfirm && pnpm store prune"
