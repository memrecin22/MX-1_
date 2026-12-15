/*
MX-1 1.0 — Personal Intelligence Workspace
Ollama Controller & Diagnostics

PURPOSE:
This JavaScript utility is designed to check and inspect the
local Ollama service used by MX-1.

CHECKS:
- Ollama API connection
- Installed model list
- Model names and sizes
- Server availability

REFERENCE:
Main MX-1 application:
MX-1-1.0-GoogleHome-Web.py

*/
const OLLAMA_HOST =
  process.env.OLLAMA_HOST || "http://127.0.0.1:11434";

async function diagnoseOllama() {
  console.log("\n=== MX-1 Ollama Diagnostics ===\n");
  console.log(`Checking: ${OLLAMA_HOST}`);

  try {
    const response = await fetch(`${OLLAMA_HOST}/api/tags`, {
      signal: AbortSignal.timeout(5000)
    });

    if (!response.ok) {
      throw new Error(`HTTP error: ${response.status}`);
    }

    const data = await response.json();
    const models = data.models || [];

    console.log("\n[OK] Ollama API is reachable.");
    console.log(`[OK] Installed models: ${models.length}\n`);

    if (models.length === 0) {
      console.log("[WARNING] No models installed.");
    }

    for (const model of models) {
      const sizeGB = (model.size / 1e9).toFixed(2);

      console.log(`- ${model.name}`);
      console.log(`  Size: ${sizeGB} GB`);
    }

    console.log("\nDiagnostics completed.");

  } catch (error) {
    console.error("\n[ERROR] Ollama connection failed.");
    console.error(error.message);
    console.log("\nMake sure Ollama is installed and running.");
    process.exitCode = 1;
  }
}
// Display available Ollama models
async function getAvailableModels() {
  const response = await fetch(`${OLLAMA_HOST}/api/tags`);
  if (!response.ok) throw new Error("Failed to retrieve models.");

  const data = await response.json();
  return data.models || [];
}

// Export controller utilities

diagnoseOllama();
