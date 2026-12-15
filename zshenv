# Sourced by every zsh, including the non-login shells that run ssh/mosh commands, so those resolve
# linuxbrew binaries (e.g. tmux) the same as interactive shells. macOS brew stays in zprofile because
# /etc/zprofile's path_helper reorders PATH after zshenv.
if [ -f "/home/linuxbrew/.linuxbrew/bin/brew" ]; then
    eval "$(/home/linuxbrew/.linuxbrew/bin/brew shellenv)"
fi

# rustup appends this to ~/.zshenv; keep it here so the dotfiles link can own the file.
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"

# User-local installs (moshi-hook, uv, claude, subhop, xagent, dot-sync); in zshenv so non-interactive ssh/mosh commands see them too.
export PATH="$HOME/.local/bin:$PATH"

# Antigravity CLI auto-compact ceiling (has no settings.json key; Claude uses env in claude-settings.json).
export AGY_CLI_AUTO_COMPACT_OVERRIDE=250000
