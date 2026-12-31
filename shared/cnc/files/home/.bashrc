export EDITOR=nvim
export VISUAL=nvim

export PNPM_HOME="${PNPM_HOME:-$HOME/.local/share/pnpm}"
[[ :$PATH: == *:"$PNPM_HOME/bin":* ]] || export PATH="$PNPM_HOME/bin:$PATH"
[[ $PATH == /usr/local/bin:* ]] || export PATH="/usr/local/bin:$PATH"

# caches and state (undo, shada, viminfo) on /var/tmp, where systemd deletes what is untouched for
# 30 days (only on arch cnc)
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/var/tmp/cache}"
export XDG_STATE_HOME="${XDG_STATE_HOME:-/var/tmp/state}"
export npm_config_cache="${npm_config_cache:-$XDG_CACHE_HOME/npm}"
[ ! -d /etc/pi ] || export PI_CODING_AGENT_DIR="${PI_CODING_AGENT_DIR:-/data/pi}"

# non-interactive ssh commands get the above exports too
[[ $- != *i* ]] && return

export PS1='\[\e[31m\][\[\e[33m\]\u\[\e[32m\]@\[\e[34m\]\h \[\e[35m\]\W\[\e[31m\]]\[\e[m\]\$ '

alias i="infra ${HOSTNAME%%.*}"
alias hx="infra ${HOSTNAME%%.*} exec --"

# for arch cncs only
alias sc="systemctl --user"
alias ssc="sudo systemctl"
alias jc="journalctl --user -u"
alias jjc="journalctl -u"
