# Graphify Run Notes

## First Run 2026-08-01

Input: `/home/chseki/projects/personal/btc-network`

Invocation: `/graphify .`

Plan/accounting context:

- Runtime: Codex in a GPT-5-based ChatGPT plan session.
- Exact model: not exposed in the runtime transcript.
- Exact reasoning effort: not exposed in the runtime transcript.
- User-observed remaining context after run: about 8%.
- Token accounting: `cost.json` shows 0 input / 0 output tokens because graphify's cost tracker only records counts present in extraction artifacts. This run used Codex worker agents for semantic extraction, and their usage was not available in the saved chunk JSON. Treat the zeros as "not captured", not "no model usage".

Run shape:

- Detected corpus: 389 files, about 252,324 words.
- AST extraction: 2,698 nodes and 7,569 raw edges.
- Semantic extraction: 10 Codex worker chunks, 386 nodes, and 414 edges.
- Final graph: 3,084 nodes, 6,969 graph edges, and 188 communities.
- Semantic cache: 148 files saved.

Known caveats:

- SQL and Terraform files were under-extracted because optional parsers `tree_sitter_sql` and `tree_sitter_hcl` were not installed.
- Diagnostics reported 644 dangling-endpoint edges and 408 collapsed undirected same-endpoint edges, mostly repeated AST reference/type edges.
- Image chunks were grouped by asset family for practicality instead of one worker per image.
