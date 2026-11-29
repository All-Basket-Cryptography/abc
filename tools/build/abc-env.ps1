[CmdletBinding()]
param(
    [string]$DataRoot = $env:ABC_DATA_ROOT
)

# Configure this process and its children. Installed executables and credentials
# can stay in their existing locations.
& {
    param([string]$ProjectDataRoot)

    if (-not $ProjectDataRoot) {
        $checkout = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '../..')).FullName
        $parent = [IO.DirectoryInfo]::new($checkout).Parent
        while ($parent -and $parent.Name -ne '.abc') {
            $parent = $parent.Parent
        }
        $ProjectDataRoot = if ($parent) { $parent.FullName } else { Join-Path $checkout '.abc' }
    }
    if ($ProjectDataRoot -notmatch '^[a-zA-Z]:[\\/]') {
        throw 'ABC storage requires an absolute Windows drive path.'
    }
    $storage = [IO.Path]::GetFullPath($ProjectDataRoot)
    $temp = Join-Path $storage 'tmp'
    $logs = Join-Path $storage 'logs'
    $locations = [ordered]@{
        ABC_DATA_ROOT                  = $storage
        ABC_ARTIFACT_DIR               = Join-Path $storage 'artifacts'
        ABC_LOG_DIR                    = $logs
        ABC_FUZZ_TARGET_DIR            = Join-Path $storage 'cache/fuzz-targets'
        TEMP                           = $temp
        TMP                            = $temp
        TMPDIR                         = $temp
        CARGO_HOME                     = Join-Path $storage 'cache/cargo'
        CARGO_TARGET_DIR               = Join-Path $storage 'crypto-providers/rust-target'
        RUSTUP_HOME                    = Join-Path $storage 'formal-tools/rustup'
        ELAN_HOME                      = Join-Path $storage 'formal-tools/elan'
        GOPATH                         = Join-Path $storage 'cache/go'
        GOMODCACHE                     = Join-Path $storage 'go-provider-cache'
        GOCACHE                        = Join-Path $storage 'go-provider-cache/cache'
        NPM_CONFIG_CACHE               = Join-Path $storage 'cache/npm'
        NPM_CONFIG_LOGS_DIR            = Join-Path $logs 'npm'
        PIP_CACHE_DIR                  = Join-Path $storage 'cache/pip'
        UV_CACHE_DIR                   = Join-Path $storage 'cache/uv'
        PYTHONPYCACHEPREFIX            = Join-Path $storage 'cache/python-bytecode'
        DOTNET_CLI_HOME                = Join-Path $storage 'crypto-providers/dotnet'
        DOTNET_BUNDLE_EXTRACT_BASE_DIR = Join-Path $temp 'dotnet-bundles'
        NUGET_PACKAGES                 = Join-Path $storage 'crypto-providers/nuget-cache'
        NUGET_HTTP_CACHE_PATH          = Join-Path $storage 'cache/nuget/http'
        NUGET_PLUGINS_CACHE_PATH       = Join-Path $storage 'cache/nuget/plugins'
        NUGET_SCRATCH                  = Join-Path $temp 'nuget'
        GRADLE_USER_HOME               = Join-Path $storage 'cache/gradle'
        ANDROID_USER_HOME              = Join-Path $storage 'cache/android'
        XDG_CACHE_HOME                 = Join-Path $storage 'cache/xdg'
        XDG_STATE_HOME                 = Join-Path $storage 'cache/xdg-state'
    }

    foreach ($directory in ($locations.Values | Select-Object -Unique)) {
        [void][IO.Directory]::CreateDirectory($directory)
    }
    foreach ($entry in $locations.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
    }
    [Environment]::SetEnvironmentVariable('PIP_LOG', (Join-Path $logs 'pip.log'), 'Process')

    $options = @{
        JAVA_TOOL_OPTIONS = '-Djava.io.tmpdir="' + $temp + '"'
        MAVEN_OPTS = '-Dmaven.repo.local="' + (Join-Path $storage 'cache/maven') + '"'
    }
    foreach ($entry in $options.GetEnumerator()) {
        $current = [Environment]::GetEnvironmentVariable($entry.Key, 'Process')
        if (-not $current -or -not $current.EndsWith($entry.Value)) {
            [Environment]::SetEnvironmentVariable($entry.Key, ("$current $($entry.Value)").Trim(), 'Process')
        }
    }

    if (-not $env:RUSTUP_TOOLCHAIN -and (Test-Path -LiteralPath (Join-Path $env:RUSTUP_HOME 'toolchains/1.92.0-x86_64-pc-windows-msvc'))) {
        $env:RUSTUP_TOOLCHAIN = '1.92.0'
    }
    $leanBin = Join-Path $storage 'formal-tools/windows/lean-4.31.0-windows/bin'
    if (Test-Path -LiteralPath (Join-Path $leanBin 'lean.exe')) {
        # Lean's bundled Clang is for Lean builds. Keep the existing native
        # compiler/toolchain first when selecting tools for other languages.
        $pathEntries = @($env:Path -split ';' | Where-Object { $_ -and $_ -ne $leanBin })
        $env:Path = ($pathEntries + $leanBin) -join ';'
    }
} $DataRoot
