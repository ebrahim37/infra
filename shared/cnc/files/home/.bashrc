export EDITOR=nvim
export VISUAL=nvim

export PNPM_HOME="$HOME/.local/share/pnpm"
export PATH="$PNPM_HOME/bin:$PATH"

# caches and state (undo, shada, viminfo) on /var/tmp, where systemd deletes what is untouched for
# 30 days (only on arch cnc)
export XDG_CACHE_HOME=/var/tmp/cache
export XDG_STATE_HOME=/var/tmp/state
export npm_config_cache="$XDG_CACHE_HOME/npm"
export PI_CODING_AGENT_DIR=/data/pi

# non-interactive ssh commands get the above exports too
[[ $- != *i* ]] && return

export PS1='\[\e[31m\][\[\e[33m\]\u\[\e[32m\]@\[\e[34m\]\h \[\e[35m\]\W\[\e[31m\]]\[\e[m\]\$ '
