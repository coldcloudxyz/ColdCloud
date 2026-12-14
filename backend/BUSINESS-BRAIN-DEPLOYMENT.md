# Business Brain deployment

This feature adds workspace-scoped catalog records, reviewed-source metadata and knowledge chunks.

## Deploy order

Run these commands from the `backend` directory after this branch is merged into `main`:

```powershell
npx wrangler d1 execute coldcloud --remote --file=migrations/2026-12-14-business-brain-complete.sql
npx wrangler deploy --keep-vars
```

Use this one idempotent migration file directly. Do not run the entire historical migrations folder against a database initialized from `schema.sql`, because some older migrations repeat columns already present in that baseline. The migration must be applied before deploying the Worker because the new API routes use `business_products`, `business_source_reviews` and `business_knowledge_chunks`.

Then deploy the frontend Worker from the repository root:

```powershell
npx wrangler deploy
```

## Included capabilities

- Workspace-scoped products and services with pricing model, variants, availability, features, restrictions and terms.
- Product catalog context added to automatic replies, manual AI replies and follow-up generation through the shared Business Brain retrieval function.
- Knowledge source preview, edit, review and delete operations.
- Chunked source retrieval with a keyword relevance ranker. Existing sources without chunks remain retrievable until edited or re-imported.
- Quality checks for incomplete profile fields, missing catalog details and unreviewed sources.
- Manual transcript-text import. This does not fetch or transcribe video URLs automatically.

## Current limitations

- Retrieval is improved keyword-based chunk retrieval, not vector/embedding semantic search.
- Scanned PDF OCR and automatic video transcription are not included.
- Quality checks flag completeness and review gaps; they do not claim to prove factual correctness or automatically resolve contradictions. A human must review imported sources.
