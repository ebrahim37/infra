export EDITOR=nvim
export VISUAL=nvim

. /etc/profile.d/10-cnc-env.sh
export PI_CODING_AGENT_DIR=/data/pi

# non-interactive ssh commands get the above exports too
[[ $- != *i* ]] && return

export PS1='\[\e[31m\][\[\e[33m\]\u\[\e[32m\]@\[\e[34m\]\h \[\e[35m\]\W\[\e[31m\]]\[\e[m\]\$ '
