#!/bin/bash

# Color definitions for terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
WHITE='\033[1;37m'
NC='\033[0m' # No Color

# Logging functions
log_info() {
    echo -e "${NC} $1"
}

log_success() {
    echo -e "${GREEN}${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

log_step() {
    echo -e "${NC} $1"
}

log_config() {
    echo -e "${CYAN}[CONFIG]${NC} $1"
}

redact_agent_args() {
    local args="$1"
    local out="" prev="" token
    # shellcheck disable=SC2086
    for token in $args; do
        if [ "$prev" = "-t" ] || [ "$prev" = "--token" ] || [ "$prev" = "--cf-access-client-secret" ]; then
            out="$out ***"
            prev="$token"
            continue
        fi
        case "$token" in
            --token=*)
                out="$out --token=***"
                prev=""
                continue
                ;;
            --cf-access-client-secret=*)
                out="$out --cf-access-client-secret=***"
                prev=""
                continue
                ;;
        esac
        out="$out $token"
        prev="$token"
    done
    echo "${out# }"
}

# Default values
service_name="lite-plus-agent"
target_dir="/opt/lite-plus-agent"
github_proxy=""
install_version="" # New parameter for specifying version
lite_service_name="lite-agent"
github_repo="nuomiiiii/Lite-Plus-agent"
custom_layout=false

 

# Detect OS
os_type=$(uname -s)
case $os_type in
    Darwin)
        os_name="darwin"
        target_dir="/usr/local/lite-plus-agent"  # Use /usr/local on macOS
        # Check if we can write to /usr/local, fallback to user directory
        if [ ! -w "/usr/local" ] && [ "$EUID" -ne 0 ]; then
            target_dir="$HOME/.lite-plus-agent"
            log_info "No write permission to /usr/local, using user directory: $target_dir"
        fi
        ;;
    Linux)
        os_name="linux"
        ;;
    FreeBSD)
        log_error "FreeBSD is not supported by install.sh (rc.d service management is not implemented). Please download Lite-Plus-agent-freebsd-<arch> manually from GitHub Releases."
        exit 1
        ;;
    MINGW*|MSYS*|CYGWIN*)
        os_name="windows"
        target_dir="/c/lite-plus-agent"  # Use C:\lite-plus-agent on Windows
        ;;
    *)
        log_error "Unsupported operating system: $os_type"
        exit 1
        ;;
esac

# Parse install-specific arguments
agent_args=""
while [[ $# -gt 0 ]]; do
    case $1 in
        --install-dir)
            [ $# -ge 2 ] || { log_error "Missing value for $1"; exit 1; }
            target_dir="$2"
            custom_layout=true
            shift 2
            ;;
        --install-service-name)
            [ $# -ge 2 ] || { log_error "Missing value for $1"; exit 1; }
            service_name="$2"
            custom_layout=true
            shift 2
            ;;
        --install-ghproxy)
            [ $# -ge 2 ] || { log_error "Missing value for $1"; exit 1; }
            github_proxy="$2"
            shift 2
            ;;
        --install-version)
            [ $# -ge 2 ] || { log_error "Missing value for $1"; exit 1; }
            install_version="$2"
            shift 2
            ;;
        --install*)
            log_warning "Unknown install parameter: $1"
            shift
            ;;
        *)
            # Non-install arguments go to agent_args
            agent_args="$agent_args $1"
            shift
            ;;
    esac
done

# Remove leading space from agent_args if present
agent_args="${agent_args# }"

# Validate install parameters before touching any paths, URLs, or service units
if [[ -z "$target_dir" ]] || [[ ! "$target_dir" =~ ^/[A-Za-z0-9._/@:+-]+$ ]] || [[ "${target_dir}/" == *"/../"* ]]; then
    log_error "Invalid install directory: $target_dir (must be an absolute path without '..' segments or special characters)"
    exit 1
fi
if [[ -z "$service_name" ]] || [[ ! "$service_name" =~ ^[A-Za-z0-9._-]+$ ]] || [[ "$service_name" == *..* ]] || [[ "$service_name" == .* ]] || [[ "$service_name" == -* ]]; then
    log_error "Invalid service name: $service_name (allowed: letters, digits, ., _, -)"
    exit 1
fi
if [[ -n "$install_version" ]] && { [[ ! "$install_version" =~ ^v?[A-Za-z0-9._-]+$ ]] || [[ "$install_version" == *..* ]] || [[ "$install_version" == .* ]] || [[ "$install_version" == -* ]]; }; then
    log_error "Invalid install version: $install_version (allowed: letters, digits, ., _, -)"
    exit 1
fi
if [[ -n "$github_proxy" ]] && [[ ! "$github_proxy" =~ ^https://[^[:space:][:cntrl:]/]+(/[^[:space:][:cntrl:]]*)?$ ]]; then
    log_error "GitHub proxy must be a valid https:// URL: $github_proxy"
    exit 1
fi

args_have_flag() {
    local args="$1"
    local name="$2"
    local token
    # shellcheck disable=SC2086
    for token in $args; do
        case "$token" in
            --"$name"|--"$name"=*)
                return 0
                ;;
        esac
    done
    return 1
}

flag_bool_value() {
    local args="$1"
    local name="$2"
    local token
    # shellcheck disable=SC2086
    for token in $args; do
        case "$token" in
            --"$name")
                echo "true"
                return
                ;;
            --"$name"=*)
                echo "${token#--$name=}"
                return
                ;;
        esac
    done
    echo "true"
}

strip_remote_control_flags() {
    local args="$1"
    local token out=""
    # shellcheck disable=SC2086
    for token in $args; do
        case "$token" in
            --enable-remote-control|--enable-remote-control=*|--disable-web-ssh|--disable-web-ssh=*)
                continue
                ;;
        esac
        out="$out $token"
    done
    echo "${out# }"
}

bool_flag_is_true() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        false|0|no|off) return 1 ;;
        *) return 0 ;;
    esac
}

managed_service_unit_exists() {
    local name="$1"
    [ -f "/etc/systemd/system/${name}.service" ] && return 0
    [ -f "/etc/init.d/${name}" ] && return 0
    [ -f "/etc/init/${name}.conf" ] && return 0
    if [ "$os_name" = "darwin" ]; then
        [ -f "/Library/LaunchDaemons/com.liteplus.${name}.plist" ] && return 0
        [ -f "/Library/LaunchDaemons/com.lite.${name}.plist" ] && return 0
        [ -f "$HOME/Library/LaunchAgents/com.liteplus.${name}.plist" ] && return 0
        [ -f "$HOME/Library/LaunchAgents/com.lite.${name}.plist" ] && return 0
    fi
    return 1
}

extract_args_after_binary() {
    local line="$1"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line#ExecStart=}"
    line="${line#exec }"
    line="${line#\"}"
    line="${line%\"}"
    # shellcheck disable=SC2086
    set -- $line
    shift
    printf '%s' "$*"
}

read_launchd_plist_args() {
    local plist="$1"
    local args=""
    if [ -x /usr/libexec/PlistBuddy ]; then
        local idx=1
        local val=""
        if ! /usr/libexec/PlistBuddy -c "Print :ProgramArguments:0" "$plist" >/dev/null 2>&1; then
            return 1
        fi
        while val=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:${idx}" "$plist" 2>/dev/null); do
            args="${args} ${val}"
            idx=$((idx + 1))
        done
        printf '%s' "${args# }"
        return 0
    fi
    if command -v python3 >/dev/null 2>&1; then
        local parsed=""
        if parsed=$(python3 - "$plist" <<'PY' 2>/dev/null
import plistlib, sys
with open(sys.argv[1], "rb") as f:
    data = plistlib.load(f)
pa = data.get("ProgramArguments")
if not isinstance(pa, list) or len(pa) == 0:
    sys.exit(1)
sys.stdout.write(" ".join(str(x) for x in pa[1:]))
PY
        ); then
            printf '%s' "$parsed"
            return 0
        fi
    fi
    if command -v plutil >/dev/null 2>&1; then
        local xml=""
        xml=$(plutil -convert xml1 -o - "$plist" 2>/dev/null) || return 1
        local parsed=""
        parsed=$(printf '%s\n' "$xml" | awk '
            BEGIN { apos = sprintf("%c", 39) }
            /<key>ProgramArguments<\/key>/ { in_key=1; next }
            in_key {
                if (/^[[:space:]]*$/) next
                if (/<array>/) { in_arr=1; in_key=0; next }
                in_key=0
                next
            }
            in_arr && /<\/array>/ { in_arr=0; next }
            in_arr && /<string>.*<\/string>/ {
                sub(/^.*<string>/, "")
                sub(/<\/string>.*$/, "")
                gsub(/&lt;/, "<")
                gsub(/&gt;/, ">")
                gsub(/&quot;/, "\"")
                gsub(/&apos;/, apos)
                gsub(/&amp;/, "\\&")
                count++
                if (count > 1) {
                    if (out != "") out = out " "
                    out = out $0
                }
            }
            END {
                if (count == 0) exit 1
                printf "%s", out
            }
        ') || return 1
        printf '%s' "$parsed"
        return 0
    fi
    return 1
}

read_service_args_from_unit() {
    local name="$1"
    local line plist=""
    if [ -f "/etc/systemd/system/${name}.service" ]; then
        line=$(grep -E '^ExecStart=' "/etc/systemd/system/${name}.service" | head -n1)
        if [ -n "$line" ]; then
            extract_args_after_binary "$line"
            return 0
        fi
    fi
    if [ -f "/etc/init.d/${name}" ]; then
        line=$(grep -E '^(ARGS|command_args)=' "/etc/init.d/${name}" | head -n1)
        if [ -n "$line" ]; then
            line="${line#ARGS=}"
            line="${line#command_args=}"
            line="${line#\"}"
            line="${line%\"}"
            printf '%s' "$line"
            return 0
        fi
    fi
    if [ -f "/etc/init/${name}.conf" ]; then
        line=$(grep -E '^[[:space:]]*exec ' "/etc/init/${name}.conf" | head -n1)
        if [ -n "$line" ]; then
            extract_args_after_binary "$line"
            return 0
        fi
    fi
    if [ "$os_name" = "darwin" ]; then
        if [[ "$target_dir" =~ ^/Users/.* ]] || [ "$EUID" -ne 0 ]; then
            if [ -f "$HOME/Library/LaunchAgents/com.liteplus.${name}.plist" ]; then
                plist="$HOME/Library/LaunchAgents/com.liteplus.${name}.plist"
            elif [ -f "/Library/LaunchDaemons/com.liteplus.${name}.plist" ]; then
                plist="/Library/LaunchDaemons/com.liteplus.${name}.plist"
            elif [ -f "$HOME/Library/LaunchAgents/com.lite.${name}.plist" ]; then
                plist="$HOME/Library/LaunchAgents/com.lite.${name}.plist"
            elif [ -f "/Library/LaunchDaemons/com.lite.${name}.plist" ]; then
                plist="/Library/LaunchDaemons/com.lite.${name}.plist"
            fi
        else
            if [ -f "/Library/LaunchDaemons/com.liteplus.${name}.plist" ]; then
                plist="/Library/LaunchDaemons/com.liteplus.${name}.plist"
            elif [ -f "$HOME/Library/LaunchAgents/com.liteplus.${name}.plist" ]; then
                plist="$HOME/Library/LaunchAgents/com.liteplus.${name}.plist"
            elif [ -f "/Library/LaunchDaemons/com.lite.${name}.plist" ]; then
                plist="/Library/LaunchDaemons/com.lite.${name}.plist"
            elif [ -f "$HOME/Library/LaunchAgents/com.lite.${name}.plist" ]; then
                plist="$HOME/Library/LaunchAgents/com.lite.${name}.plist"
            fi
        fi
        if [ -n "$plist" ]; then
            read_launchd_plist_args "$plist"
            return $?
        fi
    fi
    return 1
}

flag_path_value() {
    local args="$1"
    local name="$2"
    local prev=""
    local token
    # shellcheck disable=SC2086
    for token in $args; do
        if [ "$prev" = "--$name" ]; then
            echo "$token"
            return
        fi
        case "$token" in
            --"$name"=*)
                echo "${token#--$name=}"
                return
                ;;
        esac
        prev="$token"
    done
}

preserve_existing_config_arg() {
    if args_have_flag "$agent_args" "config"; then
        return
    fi
    local existing=""
    existing=$(read_existing_managed_service_args) || return 0
    local cfg
    cfg=$(flag_path_value "$existing" "config")
    [ -n "$cfg" ] || return 0
    [ -f "$cfg" ] || return 0
    mkdir -p "$target_dir"
    local dest="$target_dir/$(basename "$cfg")"
    if [ "$cfg" != "$dest" ] && [ ! -f "$dest" ]; then
        log_info "Copying config $(basename "$cfg") to $target_dir"
        cp -a "$cfg" "$dest"
    fi
    if [ -f "$dest" ]; then
        agent_args="${agent_args} --config ${dest}"
        agent_args="${agent_args# }"
        log_info "Keeping existing --config ${dest}"
    fi
}

read_existing_managed_service_args() {
    if managed_service_unit_exists "$service_name"; then
        read_service_args_from_unit "$service_name"
        return $?
    fi
    if [ "$custom_layout" != true ] && managed_service_unit_exists "$lite_service_name"; then
        read_service_args_from_unit "$lite_service_name"
        return $?
    fi
    return 1
}

apply_remote_control_install_args() {
    local existing=""
    local managed=false
    local existing_unit=""
    if args_have_flag "$agent_args" "enable-remote-control"; then
        return
    fi
    if args_have_flag "$agent_args" "disable-web-ssh"; then
        if bool_flag_is_true "$(flag_bool_value "$agent_args" "disable-web-ssh")"; then
            agent_args="$(strip_remote_control_flags "$agent_args") --enable-remote-control=false"
        else
            agent_args="$(strip_remote_control_flags "$agent_args") --enable-remote-control=true"
        fi
        agent_args="${agent_args# }"
        return
    fi
    if managed_service_unit_exists "$service_name"; then
        existing_unit="$service_name"
    elif [ "$custom_layout" != true ] && managed_service_unit_exists "$lite_service_name"; then
        existing_unit="$lite_service_name"
    fi
    if [ -n "$existing_unit" ]; then
        if existing=$(read_service_args_from_unit "$existing_unit"); then
            managed=true
        else
            log_warning "Existing service unit for ${existing_unit} could not be parsed; defaulting remote control to disabled"
            agent_args="${agent_args} --enable-remote-control=false"
            agent_args="${agent_args# }"
            return
        fi
    fi
    if [ "$managed" != true ]; then
        agent_args="${agent_args} --enable-remote-control=false"
        agent_args="${agent_args# }"
        return
    fi
    if args_have_flag "$existing" "enable-remote-control"; then
        if bool_flag_is_true "$(flag_bool_value "$existing" "enable-remote-control")"; then
            agent_args="${agent_args} --enable-remote-control=true"
        else
            agent_args="${agent_args} --enable-remote-control=false"
        fi
        agent_args="${agent_args# }"
        return
    fi
    if args_have_flag "$existing" "disable-web-ssh"; then
        if bool_flag_is_true "$(flag_bool_value "$existing" "disable-web-ssh")"; then
            agent_args="${agent_args} --enable-remote-control=false"
        else
            agent_args="${agent_args} --enable-remote-control=true"
        fi
        agent_args="${agent_args# }"
        return
    fi
    agent_args="${agent_args} --enable-remote-control=true"
    agent_args="${agent_args# }"
}

apply_remote_control_install_args


agent_path="${target_dir}/Lite-Plus-agent"
if [ "$os_name" = "darwin" ] && command -v brew >/dev/null 2>&1; then
    # On macOS with Homebrew, we can run without root for dependencies
    require_root_for_deps=false
else
    require_root_for_deps=true
fi

if [ "$EUID" -ne 0 ] && [ "$require_root_for_deps" = true ]; then
    log_error "Please run as root"
    exit 1
fi

echo -e "${WHITE}===========================================${NC}"
echo -e "${WHITE}    Lite-Plus Agent Installation Script     ${NC}"
echo -e "${WHITE}===========================================${NC}"
echo ""
log_config "Installation configuration:"
log_config "  Service name: ${GREEN}$service_name${NC}"
log_config "  Install directory: ${GREEN}$target_dir${NC}"
log_config "  GitHub proxy: ${GREEN}${github_proxy:-"(direct)"}${NC}"
log_config "  Binary: ${GREEN}$agent_path${NC}"
log_config "  Binary arguments: ${GREEN}$(redact_agent_args "$agent_args")${NC}"
if [ -n "$install_version" ]; then
    log_config "  Specified agent version: ${GREEN}$install_version${NC}"
else
    log_config "  Agent version: ${GREEN}Latest${NC}"
fi
echo ""

new_service_running() {
    if command -v systemctl >/dev/null 2>&1; then
        systemctl is-active --quiet "${service_name}.service"
        return $?
    fi
    if command -v rc-service >/dev/null 2>&1; then
        rc-service "${service_name}" status >/dev/null 2>&1
        return $?
    fi
    if [ -x "/etc/init.d/${service_name}" ]; then
        "/etc/init.d/${service_name}" status >/dev/null 2>&1
        return $?
    fi
    if [ "$os_name" = "darwin" ] && command -v launchctl >/dev/null 2>&1; then
        launchctl print "system/com.liteplus.${service_name}" >/dev/null 2>&1 && return 0
        launchctl print "gui/$(id -u)/com.liteplus.${service_name}" >/dev/null 2>&1 && return 0
        launchctl print "system/com.lite.${service_name}" >/dev/null 2>&1 && return 0
        launchctl print "gui/$(id -u)/com.lite.${service_name}" >/dev/null 2>&1 && return 0
        return 1
    fi
    if command -v initctl >/dev/null 2>&1; then
        initctl status "${service_name}" 2>/dev/null | grep -q "start/running"
        return $?
    fi
    return 1
}

wait_new_service() {
    local i
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        if new_service_running; then
            return 0
        fi
        sleep 1
    done
    return 1
}

preserve_existing_config_arg

install_dependencies() {
    log_step "Checking and installing dependencies..."

    local deps="curl"
    local missing_deps=""
    for cmd in $deps; do
        if ! command -v $cmd >/dev/null 2>&1; then
            missing_deps="$missing_deps $cmd"
        fi
    done

    if [ -n "$missing_deps" ]; then
        # Check package manager and install dependencies
        if command -v apt >/dev/null 2>&1; then
            log_info "Using apt to install dependencies..."
            apt update
            apt install -y $missing_deps
        elif command -v yum >/dev/null 2>&1; then
            log_info "Using yum to install dependencies..."
            yum install -y $missing_deps
        elif command -v apk >/dev/null 2>&1; then
            log_info "Using apk to install dependencies..."
            apk add $missing_deps
        elif command -v brew >/dev/null 2>&1; then
            log_info "Using Homebrew to install dependencies..."
            brew install $missing_deps
        else
            log_error "No supported package manager found (apt/yum/apk/brew)"
            exit 1
        fi
        
        # Verify installation
        for cmd in $missing_deps; do
            if ! command -v $cmd >/dev/null 2>&1; then
                log_error "Failed to install $cmd"
                exit 1
            fi
        done
        log_success "Dependencies installed successfully"
    else
        log_success "Dependencies already satisfied"
    fi
}

 
# Install dependencies
install_dependencies

 

# Architecture detection with platform-specific support
arch=$(uname -m)
case $arch in
    x86_64)
        arch="amd64"
        ;;
    aarch64|arm64)
        arch="arm64"
        ;;
    loongarch64|loong64)
        arch="loong64"
        ;;
    i386|i686)
        # x86 (32-bit) support
        case $os_name in
            linux|windows)
                arch="386"
                ;;
            *)
                log_error "32-bit x86 architecture not supported on $os_name"
                exit 1
                ;;
        esac
        ;;
    armv7*|armv6*)
        # ARM 32-bit support
        case $os_name in
            linux)
                arch="arm"
                ;;
            *)
                log_error "32-bit ARM architecture not supported on $os_name"
                exit 1
                ;;
        esac
        ;;
    *)
        log_error "Unsupported architecture: $arch on $os_name"
        exit 1
        ;;
esac
log_info "Detected OS: ${GREEN}$os_name${NC}, Architecture: ${GREEN}$arch${NC}"

version_to_install="latest"
if [ -n "$install_version" ]; then
    log_info "Attempting to install specified version: ${GREEN}$install_version${NC}"
    version_to_install="$install_version"
else
    log_info "No version specified, installing the latest version."
fi

# Construct download URL
file_name="Lite-Plus-agent-${os_name}-${arch}"
if [ "$version_to_install" = "latest" ]; then
    download_path="latest/download"
else
    download_path="download/${version_to_install}"
fi

build_download_url() {
    local repo="$1"
    local name="$2"
    if [ -n "$github_proxy" ]; then
        echo "${github_proxy%/}/https://github.com/${repo}/releases/${download_path}/${name}"
    else
        echo "https://github.com/${repo}/releases/${download_path}/${name}"
    fi
}

build_release_api_url() {
    local repo="$1"
    if [ "$version_to_install" = "latest" ]; then
        echo "https://api.github.com/repos/${repo}/releases/latest"
    else
        echo "https://api.github.com/repos/${repo}/releases/tags/${version_to_install}"
    fi
}

compute_sha256() {
    local target="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -- "$target" | awk '{print tolower($1)}'
        return 0
    fi
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -- "$target" | awk '{print tolower($1)}'
        return 0
    fi
    if command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$target" | awk '{print tolower($NF)}'
        return 0
    fi
    return 1
}

lookup_sha256_in_sums() {
    local sums_file="$1"
    local target_name="$2"
    awk -v target="$target_name" '
        {
            sub(/\r$/, "")
            if (NF == 2) {
                digest = tolower($1)
                name = $2
                sub(/^\*/, "", name)
                sub(/^\.\//, "", name)
                if (name == target && length(digest) == 64 && digest ~ /^[0-9a-f]+$/) {
                    print digest
                    found = 1
                    exit 0
                }
            }
        }
        END {
            if (!found) exit 1
        }
    ' "$sums_file"
}

lookup_sha256_in_release_json_awk() {
    local json_file="$1"
    local target_name="$2"
    awk -v target="$target_name" '
        BEGIN {
            depth = 0
            in_str = 0
            esc = 0
            capture = 0
            str = ""
            assets_arr_depth = 0
            in_asset = 0
            asset_name = ""
            asset_digest = ""
            found = 0
        }
        {
            n = length($0)
            for (i = 1; i <= n; i++) {
                ch = substr($0, i, 1)
                if (in_str) {
                    if (esc) {
                        if (capture) str = str "\\" ch
                        esc = 0
                    } else if (ch == "\\") {
                        esc = 1
                    } else if (ch == "\"") {
                        in_str = 0
                        if (kind[depth] == "{") {
                            if (!after_colon[depth]) {
                                cur_key[depth] = str
                            } else {
                                if (in_asset && depth == assets_arr_depth + 1) {
                                    if (cur_key[depth] == "name") {
                                        asset_name = str
                                    } else if (cur_key[depth] == "digest") {
                                        asset_digest = str
                                    }
                                }
                                cur_key[depth] = ""
                                after_colon[depth] = 0
                            }
                        }
                        str = ""
                        capture = 0
                    } else {
                        if (capture) str = str ch
                    }
                    continue
                }
                if (ch == "\"") {
                    in_str = 1
                    esc = 0
                    str = ""
                    capture = 0
                    if (kind[depth] == "{") {
                        if (!after_colon[depth] && (depth == 1 || (in_asset && depth == assets_arr_depth + 1))) {
                            capture = 1
                        } else if (after_colon[depth] && in_asset && depth == assets_arr_depth + 1 && (cur_key[depth] == "name" || cur_key[depth] == "digest")) {
                            capture = 1
                        }
                    }
                } else if (ch == "{") {
                    if (assets_arr_depth > 0 && depth == assets_arr_depth) {
                        in_asset = 1
                        asset_name = ""
                        asset_digest = ""
                    }
                    depth++
                    kind[depth] = "{"
                    cur_key[depth] = ""
                    after_colon[depth] = 0
                } else if (ch == "}") {
                    if (in_asset && depth == assets_arr_depth + 1) {
                        if (asset_name == target && substr(asset_digest, 1, 7) == "sha256:") {
                            hex = tolower(substr(asset_digest, 8))
                            if (length(hex) == 64 && hex ~ /^[0-9a-f]+$/) {
                                print hex
                                found = 1
                                exit 0
                            }
                        }
                        in_asset = 0
                        asset_name = ""
                        asset_digest = ""
                    }
                    if (depth > 0) {
                        delete kind[depth]
                        delete cur_key[depth]
                        delete after_colon[depth]
                        depth--
                    }
                    if (depth > 0 && kind[depth] == "{") {
                        cur_key[depth] = ""
                        after_colon[depth] = 0
                    }
                } else if (ch == "[") {
                    is_assets = (depth == 1 && kind[1] == "{" && cur_key[1] == "assets" && after_colon[1])
                    depth++
                    kind[depth] = "["
                    cur_key[depth] = ""
                    after_colon[depth] = 0
                    if (is_assets) {
                        assets_arr_depth = depth
                    }
                } else if (ch == "]") {
                    if (assets_arr_depth > 0 && depth == assets_arr_depth) {
                        assets_arr_depth = 0
                    }
                    if (depth > 0) {
                        delete kind[depth]
                        delete cur_key[depth]
                        delete after_colon[depth]
                        depth--
                    }
                    if (depth > 0 && kind[depth] == "{") {
                        cur_key[depth] = ""
                        after_colon[depth] = 0
                    }
                } else if (ch == ":") {
                    if (depth > 0 && kind[depth] == "{") {
                        after_colon[depth] = 1
                    }
                } else if (ch == ",") {
                    if (depth > 0 && kind[depth] == "{") {
                        cur_key[depth] = ""
                        after_colon[depth] = 0
                    }
                }
            }
        }
        END {
            if (!found) exit 1
        }
    ' "$json_file"
}

lookup_sha256_in_release_json() {
    local json_file="$1"
    local target_name="$2"
    local digest="" hex=""
    if command -v jq >/dev/null 2>&1; then
        digest=$(jq -r --arg name "$target_name" '
            [(.assets // [])[] | select(.name == $name) | .digest | select(type == "string")] | .[0] // empty
        ' "$json_file" 2>/dev/null) || digest=""
        if [[ "$digest" == sha256:* ]]; then
            hex="$(printf '%s' "${digest#sha256:}" | tr '[:upper:]' '[:lower:]')"
            if [ "${#hex}" -eq 64 ] && [[ "$hex" =~ ^[0-9a-f]+$ ]]; then
                printf '%s\n' "$hex"
                return 0
            fi
        fi
    fi
    if command -v python3 >/dev/null 2>&1; then
        hex=$(python3 - "$json_file" "$target_name" <<'PY' 2>/dev/null
import json, re, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
target = sys.argv[2]
for asset in data.get("assets") or []:
    if isinstance(asset, dict) and asset.get("name") == target:
        digest = asset.get("digest")
        if isinstance(digest, str):
            m = re.fullmatch(r"sha256:([0-9a-fA-F]{64})", digest)
            if m:
                sys.stdout.write(m.group(1).lower() + "\n")
                sys.exit(0)
sys.exit(1)
PY
        ) || hex=""
        if [ "${#hex}" -eq 64 ] && [[ "$hex" =~ ^[0-9a-f]+$ ]]; then
            printf '%s\n' "$hex"
            return 0
        fi
    fi
    lookup_sha256_in_release_json_awk "$json_file" "$target_name"
}

log_step "Creating installation directory: ${GREEN}$target_dir${NC}"
mkdir -p "$target_dir"

# curl -o cannot overwrite a running executable (ETXTBSY / "Text file busy").
# Write a new inode and verify SHA-256 against SHA256SUMS (or GitHub Release
# API assets[].digest fallback) before replacing $agent_path so a live
# Lite-Plus-agent keeps running until the service restarts.
download_path_tmp="${agent_path}.new.$$"
sums_path_tmp="${agent_path}.SHA256SUMS.$$"
release_json_tmp="${agent_path}.release.json.$$"
rm -f "$download_path_tmp" "$sums_path_tmp" "$release_json_tmp"

download_url="$(build_download_url "$github_repo" "$file_name")"
sums_url="$(build_download_url "$github_repo" "SHA256SUMS")"
if [ -n "$github_proxy" ]; then
    log_step "Downloading $file_name via proxy..."
else
    log_step "Downloading $file_name directly..."
fi
log_info "URL: ${CYAN}$download_url${NC}"
if ! curl --fail --show-error -L -A "Lite-Plus-agent-install (+https://github.com/nuomiiiii/Lite-Plus-agent)" -o "$download_path_tmp" "$download_url"; then
    rm -f "$download_path_tmp" "$sums_path_tmp" "$release_json_tmp"
    log_error "Download failed"
    exit 1
fi

expected_sha256=""
log_step "Downloading SHA256SUMS..."
log_info "URL: ${CYAN}$sums_url${NC}"
if curl --fail --show-error -L -A "Lite-Plus-agent-install (+https://github.com/nuomiiiii/Lite-Plus-agent)" -o "$sums_path_tmp" "$sums_url"; then
    expected_sha256="$(lookup_sha256_in_sums "$sums_path_tmp" "$file_name")" || expected_sha256=""
fi
rm -f "$sums_path_tmp"

if [ "${#expected_sha256}" -ne 64 ] || [[ ! "$expected_sha256" =~ ^[0-9a-f]+$ ]]; then
    release_api_url="$(build_release_api_url "$github_repo")"
    log_warning "SHA256SUMS unavailable or missing entry for ${file_name}; falling back to GitHub Release API digest..."
    log_info "URL: ${CYAN}$release_api_url${NC}"
    if curl --fail --silent --show-error -L -H "Accept: application/vnd.github+json" -A "Lite-Plus-agent-install (+https://github.com/nuomiiiii/Lite-Plus-agent)" -o "$release_json_tmp" "$release_api_url"; then
        expected_sha256="$(lookup_sha256_in_release_json "$release_json_tmp" "$file_name")" || expected_sha256=""
    fi
    rm -f "$release_json_tmp"
fi

if [ "${#expected_sha256}" -ne 64 ] || [[ ! "$expected_sha256" =~ ^[0-9a-f]+$ ]]; then
    rm -f "$download_path_tmp"
    log_error "Failed to obtain a valid SHA-256 checksum for ${file_name} from SHA256SUMS or GitHub Release API; refusing to install unverified binary"
    exit 1
fi

actual_sha256="$(compute_sha256 "$download_path_tmp")" || true
if [ "${#actual_sha256}" -ne 64 ] || [[ ! "$actual_sha256" =~ ^[0-9a-f]+$ ]]; then
    rm -f "$download_path_tmp"
    log_error "Unable to compute SHA-256 checksum (install sha256sum, shasum, or openssl); aborting"
    exit 1
fi

if [ "$actual_sha256" != "$expected_sha256" ]; then
    rm -f "$download_path_tmp"
    log_error "SHA-256 verification failed for ${file_name} (expected ${expected_sha256}, got ${actual_sha256}); aborting"
    exit 1
fi
log_success "Verified ${file_name} SHA-256 checksum."

chmod +x "$download_path_tmp"
if ! mv -f "$download_path_tmp" "$agent_path"; then
    log_error "Failed to replace ${agent_path}"
    rm -f "$download_path_tmp"
    exit 1
fi
log_success "Lite-Plus-agent installed to ${GREEN}$agent_path${NC}"

# Detect init system and configure service
log_step "Configuring system service..."

# Function to detect actual init system
detect_init_system() {
    # Check if running on NixOS (special case)
    if [ -f /etc/NIXOS ]; then
        echo "nixos"
        return
    fi
    
    # Alpine Linux MUST be checked first
    # Alpine always uses OpenRC, even in containers where PID 1 might be different
    if [ -f /etc/alpine-release ]; then
        if command -v rc-service >/dev/null 2>&1 || [ -f /sbin/openrc-run ]; then
            echo "openrc"
            return
        fi
    fi
    
    # Get PID 1 process for other detection
    local pid1_process=$(ps -p 1 -o comm= 2>/dev/null | tr -d ' ')
    
    # If PID 1 is systemd, use systemd
    if [ "$pid1_process" = "systemd" ] || [ -d /run/systemd/system ]; then
        if command -v systemctl >/dev/null 2>&1; then
            # Additional verification that systemd is actually functioning
            if systemctl list-units >/dev/null 2>&1; then
                echo "systemd"
                return
            fi
        fi
    fi
    
    # Check for Gentoo OpenRC (PID 1 is openrc-init)
    if [ "$pid1_process" = "openrc-init" ]; then
        if command -v rc-service >/dev/null 2>&1; then
            echo "openrc"
            return
        fi
    fi
    
    # Check for other OpenRC systems (not Alpine, already handled)
    # Some systems use traditional init with OpenRC
    if [ "$pid1_process" = "init" ] && [ ! -f /etc/alpine-release ]; then
        # Check if OpenRC is actually managing services
        if [ -d /run/openrc ] && command -v rc-service >/dev/null 2>&1; then
            echo "openrc"
            return
        fi
        # Check for OpenRC files
        if [ -f /sbin/openrc ] && command -v rc-service >/dev/null 2>&1; then
            echo "openrc"
            return
        fi
    fi
    
    # Check for OpenWrt's procd
    if command -v uci >/dev/null 2>&1 && [ -f /etc/rc.common ]; then
        echo "procd"
        return
    fi
    
    # Check for macOS launchd
    if [ "$os_name" = "darwin" ] && command -v launchctl >/dev/null 2>&1; then
        echo "launchd"
        return
    fi
    
    # Fallback: if systemctl exists and appears functional, assume systemd
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl list-units >/dev/null 2>&1; then
            echo "systemd"
            return
        fi
    fi
    
    # Last resort: check for OpenRC without other indicators
    if command -v rc-service >/dev/null 2>&1 && [ -d /etc/init.d ]; then
        echo "openrc"
        return
    fi

    # check for Upstart (CentOS 6)
    if command -v initctl >/dev/null 2>&1 && [ -d /etc/init ]; then
        echo "upstart"
        return
    fi
    
    echo "unknown"
}

init_system=$(detect_init_system)
log_info "Detected init system: ${GREEN}$init_system${NC}"

# Handle each init system
if [ "$init_system" = "nixos" ]; then
    log_warning "NixOS detected. System services must be configured declaratively."
    log_info "Please add the following to your NixOS configuration:"
    echo ""
    echo -e "${CYAN}systemd.services.${service_name} = {${NC}"
    echo -e "${CYAN}  description = \"Lite Agent Service\";${NC}"
    echo -e "${CYAN}  after = [ \"network.target\" ];${NC}"
    echo -e "${CYAN}  wantedBy = [ \"multi-user.target\" ];${NC}"
    echo -e "${CYAN}  serviceConfig = {${NC}"
    echo -e "${CYAN}    Type = \"simple\";${NC}"
    echo -e "${CYAN}    ExecStart = \"${agent_path} ${agent_args}\";${NC}"
    echo -e "${CYAN}    WorkingDirectory = \"${target_dir}\";${NC}"
    echo -e "${CYAN}    Restart = \"always\";${NC}"
    echo -e "${CYAN}    User = \"root\";${NC}"
    echo -e "${CYAN}    Environment = [ \"GODEBUG=disablethp=1\" ];${NC}"
    echo -e "${CYAN}  };${NC}"
    echo -e "${CYAN}};${NC}"
    echo ""
    log_info "Then run: sudo nixos-rebuild switch"
    log_warning "Service not started automatically on NixOS. Please rebuild your configuration."
elif [ "$init_system" = "openrc" ]; then
    # OpenRC service configuration
    log_info "Using OpenRC for service management"
    service_file="/etc/init.d/${service_name}"
    cat > "$service_file" << EOF
#!/sbin/openrc-run

name="Lite-Plus Agent Service"
description="Lite monitoring agent"
command="${agent_path}"
command_args="${agent_args}"
command_user="root"
directory="${target_dir}"
# Keep Go heap off Linux transparent huge pages so idle RSS can return.
supervise_daemon_args="--env GODEBUG=disablethp=1"
pidfile="/run/${service_name}.pid"
retry="SIGTERM/30"
supervisor=supervise-daemon

depend() {
    need net
    after network
}
EOF

    # Set permissions and enable service
    chmod +x "$service_file"
    rc-update add ${service_name} default
    rc-service ${service_name} restart || rc-service ${service_name} start
    log_success "OpenRC service configured and started"
elif [ "$init_system" = "systemd" ]; then
    # Systemd service configuration
    log_info "Using systemd for service management"
    service_file="/etc/systemd/system/${service_name}.service"
    cat > "$service_file" << EOF
[Unit]
Description=Lite-Plus Agent Service
After=network.target lite-plus-firewall.service ssh.service sshd.service

[Service]
Type=simple
ExecStart=${agent_path} ${agent_args}
WorkingDirectory=${target_dir}
Restart=always
User=root
Environment=GODEBUG=disablethp=1

[Install]
WantedBy=multi-user.target
EOF

    # Reload systemd and start service
    systemctl daemon-reload
    systemctl enable ${service_name}.service
    systemctl restart ${service_name}.service
    log_success "Systemd service configured and started"
elif [ "$init_system" = "procd" ]; then
    # procd service configuration (OpenWrt)
    log_info "Using procd for service management"
    service_file="/etc/init.d/${service_name}"
    cat > "$service_file" << EOF
#!/bin/sh /etc/rc.common

START=99
STOP=10

USE_PROCD=1

PROG="${agent_path}"
ARGS="${agent_args}"

start_service() {
    procd_open_instance
    procd_set_param command \$PROG \$ARGS
    procd_set_param env GODEBUG=disablethp=1
    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_set_param user root
    procd_close_instance
}

stop_service() {
    killall \$(basename \$PROG)
}

reload_service() {
    stop
    start
}
EOF

    # Set permissions and enable service
    chmod +x "$service_file"
    /etc/init.d/${service_name} enable
    /etc/init.d/${service_name} restart || /etc/init.d/${service_name} start
    log_success "procd service configured and started"
elif [ "$init_system" = "launchd" ]; then
    # macOS launchd service configuration
    log_info "Using launchd for service management"
    
    # Determine if this should be a system or user service based on installation directory
    if [[ "$target_dir" =~ ^/Users/.* ]] || [ "$EUID" -ne 0 ]; then
        # User-level service (LaunchAgent)
        plist_dir="$HOME/Library/LaunchAgents"
        plist_file="$plist_dir/com.liteplus.${service_name}.plist"
        log_info "Installing as user-level service (LaunchAgent)"
        mkdir -p "$plist_dir"
        service_user="$(whoami)"
        log_dir="$HOME/Library/Logs"
    else
        # System-level service (LaunchDaemon)
        plist_dir="/Library/LaunchDaemons"
        plist_file="$plist_dir/com.liteplus.${service_name}.plist"
        log_info "Installing as system-level service (LaunchDaemon)"
        service_user="root"
        log_dir="/var/log"
    fi
    
    # Create the launchd plist file
    cat > "$plist_file" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.liteplus.${service_name}</string>
    <key>ProgramArguments</key>
    <array>
        <string>${agent_path}</string>
EOF
    
    # Add program arguments if provided
    if [ -n "$agent_args" ]; then
        echo "$agent_args" | xargs -n1 printf "        <string>%s</string>\n" >> "$plist_file"
    fi
    
    cat >> "$plist_file" << EOF
    </array>
    <key>WorkingDirectory</key>
    <string>${target_dir}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>UserName</key>
    <string>${service_user}</string>
    <key>StandardOutPath</key>
    <string>${log_dir}/${service_name}.log</string>
    <key>StandardErrorPath</key>
    <string>${log_dir}/${service_name}.log</string>
</dict>
</plist>
EOF
    
    # Load and start the service
    if [[ "$target_dir" =~ ^/Users/.* ]] || [ "$EUID" -ne 0 ]; then
        launchctl bootout gui/$(id -u) "$plist_file" 2>/dev/null || true
        if launchctl bootstrap gui/$(id -u) "$plist_file"; then
            log_success "User-level launchd service configured and started"
        else
            log_error "Failed to load user-level launchd service"
            exit 1
        fi
    else
        launchctl bootout system "$plist_file" 2>/dev/null || true
        if launchctl bootstrap system "$plist_file"; then
            log_success "System-level launchd service configured and started"
        else
            log_error "Failed to load system-level launchd service"
            exit 1
        fi
    fi
elif [ "$init_system" = "upstart" ]; then
    # Upstart service configuration
    log_info "Using upstart for service management"
    service_file="/etc/init/${service_name}.conf"
    cat > "$service_file" << EOF
# Lite-Plus Agent
description "Lite-Plus Agent Service"

chdir ${target_dir}
start on filesystem or runlevel [2345]
stop on runlevel [!2345]

respawn
respawn limit 10 5
umask 022

console none

pre-start script
    test -x ${agent_path} || { stop; exit 0; }
end script

# Start
script
    exec ${agent_path} ${agent_args}
end script
EOF
    # enable Upstart unit
    initctl reload-configuration
    initctl restart ${service_name} 2>/dev/null || initctl start ${service_name}
    log_success "Upstart service configured and started"
else
    log_error "Unsupported or unknown init system detected: $init_system"
    log_error "Supported init systems: systemd, openrc, procd, launchd"
    exit 1
fi

if [ "$init_system" != "nixos" ]; then
    if ! wait_new_service; then
        log_error "Lite-Plus-agent service ${service_name} did not become running"
        exit 1
    fi
    if [ "$custom_layout" != true ] && [ "$service_name" != "$lite_service_name" ] && managed_service_unit_exists "$lite_service_name"; then
        log_step "Retiring previous service ${lite_service_name} after Lite-Plus-agent is running..."
        if command -v systemctl >/dev/null 2>&1 && [ -f "/etc/systemd/system/${lite_service_name}.service" ]; then
            systemctl disable --now "${lite_service_name}.service" >/dev/null 2>&1 || true
            rm -f "/etc/systemd/system/${lite_service_name}.service"
            systemctl daemon-reload >/dev/null 2>&1 || true
        elif command -v rc-service >/dev/null 2>&1 && [ -f "/etc/init.d/${lite_service_name}" ]; then
            rc-service "${lite_service_name}" stop >/dev/null 2>&1 || true
            rc-update del "${lite_service_name}" default >/dev/null 2>&1 || true
            rm -f "/etc/init.d/${lite_service_name}"
        elif [ -f "/etc/init.d/${lite_service_name}" ]; then
            "/etc/init.d/${lite_service_name}" stop >/dev/null 2>&1 || true
            "/etc/init.d/${lite_service_name}" disable >/dev/null 2>&1 || true
            rm -f "/etc/init.d/${lite_service_name}"
        elif command -v initctl >/dev/null 2>&1 && [ -f "/etc/init/${lite_service_name}.conf" ]; then
            initctl stop "${lite_service_name}" >/dev/null 2>&1 || true
            rm -f "/etc/init/${lite_service_name}.conf"
        elif [ "$os_name" = "darwin" ] && command -v launchctl >/dev/null 2>&1; then
            for plist in "/Library/LaunchDaemons/com.lite.${lite_service_name}.plist" "$HOME/Library/LaunchAgents/com.lite.${lite_service_name}.plist"; do
                if [ -f "$plist" ]; then
                    launchctl bootout system "$plist" >/dev/null 2>&1 || launchctl bootout "gui/$(id -u)" "$plist" >/dev/null 2>&1 || true
                    rm -f "$plist"
                fi
            done
        fi
    fi
fi

echo ""
echo -e "${WHITE}===========================================${NC}"
if [ -f /etc/NIXOS ]; then
    log_success "Lite-Plus-agent binary installed!"
    log_warning "NixOS requires declarative service configuration."
    log_info "Please add the service configuration to your NixOS config and rebuild."
else
    log_success "Lite-Plus-agent installation completed!"
fi
log_config "Service: ${GREEN}$service_name${NC}"
log_config "Process: ${GREEN}$agent_path${NC}"
log_config "Arguments: ${GREEN}$(redact_agent_args "$agent_args")${NC}"
echo -e "${WHITE}===========================================${NC}"
