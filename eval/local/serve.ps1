<#
.SYNOPSIS
  Start llama.cpp llama-server for one local model with deterministic settings.

.EXAMPLE
  ./eval/local/serve.ps1 -Model qwen3-4b -Port 8081

.NOTES
  Sampling temperature is set per request by the logprob adapter
  (temperature 0, max_tokens 1); the fixed seed only matters if a client
  ever samples. One slot (--parallel 1) keeps the alert-state prompt cache
  warm across the per-question requests of one alert.
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("qwen3-4b", "llama3.2-3b", "phi4-mini", "qwen3-8b")]
    [string]$Model,
    [int]$Port = 8081,
    [string]$ModelsDir = $(if ($env:MODELS_DIR) { $env:MODELS_DIR } else { "E:\models\gguf" }),
    [int]$CtxSize = $(if ($env:CTX_SIZE) { [int]$env:CTX_SIZE } else { 8192 }),
    [string]$LlamaServer = $(if ($env:LLAMA_SERVER) { $env:LLAMA_SERVER } else { "llama-server" })
)

$ErrorActionPreference = "Stop"

$files = @{
    "qwen3-4b"    = "Qwen3-4B-Instruct-2507-Q4_K_M.gguf"
    "llama3.2-3b" = "Llama-3.2-3B-Instruct-Q4_K_M.gguf"
    "phi4-mini"   = "Phi-4-mini-instruct-Q4_K_M.gguf"
    "qwen3-8b"    = "Qwen3-8B-Q4_K_M.gguf"
}

$modelPath = Join-Path $ModelsDir $files[$Model]
if (-not (Test-Path -LiteralPath $modelPath)) {
    throw "model file not found: $modelPath (see eval/local/models.json for the pinned download URL)"
}

& $LlamaServer `
    --model $modelPath `
    --alias $Model `
    --host 127.0.0.1 `
    --port $Port `
    --ctx-size $CtxSize `
    --n-gpu-layers 99 `
    --parallel 1 `
    --seed 42 `
    --flash-attn auto `
    --jinja `
    --no-webui
exit $LASTEXITCODE
