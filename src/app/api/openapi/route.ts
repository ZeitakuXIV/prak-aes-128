import { readFile } from "node:fs/promises";
import path from "node:path";

/** Serve the OpenAPI YAML specification from docs/openapi.yaml. */
export async function GET() {
  const specPath = path.join(process.cwd(), "docs", "openapi.yaml");
  const spec = await readFile(specPath, "utf-8");

  return new Response(spec, {
    headers: {
      "Content-Type": "application/yaml; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}
