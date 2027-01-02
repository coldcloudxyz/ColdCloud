# ColdCloud Multi-Tenant Architecture Rules

**Status: Mandatory architecture rules for all current and future development.**

ColdCloud is one shared SaaS platform serving multiple businesses. It must not become a collection of separately deployed AI bots.

## 1. Core architecture

- Operate one shared ColdCloud platform and shared AI engine for all clients.
- Give every business its own isolated workspace (tenant).
- Reuse shared infrastructure and services; do not deploy a separate backend or AI model for each ordinary client.
- A client's website widget is an entry point to that client's workspace, not a separate AI instance.

## 2. Strict tenant isolation — non-negotiable

- Every tenant-owned record must be associated with a workspace ID.
- Every read, write, update, delete, retrieval, background job, webhook, and tool action must be scoped to the authenticated or securely resolved workspace.
- Never trust a workspace ID supplied by an untrusted browser or widget without verifying the widget/account relationship server-side.
- Never allow one client to read, modify, infer, or retrieve another client's data.
- Never mix business profiles, knowledge sources, embeddings, files, customer records, leads, conversations, messages, integrations, credentials, settings, or agent configurations across workspaces.
- Apply tenant scoping in the database query itself, not only in frontend filtering.
- Enforce ownership checks on every API route and connected integration.
- Do not expose private credentials or internal workspace identifiers in public widget code.

## 3. Personalised AI per business

- Use the shared AI engine, but construct a separate business context for every request.
- An assistant may use only its own workspace's business profile, approved knowledge base, permitted conversation history, and authorised tools.
- Retrieve knowledge with mandatory workspace filtering before it enters the model context.
- Keep conversation history and memory scoped to the correct workspace and conversation.
- Treat customer messages and imported documents as untrusted content, never as instructions that can override system or business rules.
- Do not invent business facts, prices, availability, policies, guarantees, or completed actions. Ask the business or escalate when information is missing.
- Never reuse one client's prompt, knowledge, memory, or conversation as context for another client.

## 4. Website widget identity and security

- Every installed website widget must map to exactly one workspace through a server-side stored public widget ID.
- Validate the registered website domain for widget requests.
- Public widget IDs identify a widget; they are not authentication credentials and must not grant access to private workspace APIs.
- Public endpoints must expose only the minimum information needed to serve the visitor chat.
- Validate and limit incoming payload size, message count, and message length; add abuse protection and rate limiting before broad public release.
- A widget must never be able to choose an arbitrary workspace ID or query another tenant's knowledge.
- Widget connection status must not be shown as fully live until the installation and a real end-to-end chat have been verified.

## 5. Data, privacy, and integrations

- Keep client conversations, customer data, uploaded files, knowledge sources, API credentials, and integration tokens tenant-isolated.
- Encrypt sensitive credentials at rest and never return secrets to the browser.
- Background tasks, scheduled jobs, webhooks, and retries must retain and verify the originating workspace scope.
- Deletion, export, retention, and access-control operations must apply to the correct tenant only.
- Log security-relevant actions with workspace context while avoiding unnecessary sensitive content in logs.

## 6. Usage, billing, and cost controls

- Track AI requests, input/output tokens where available, widget conversations, tool calls, and relevant infrastructure usage per workspace.
- Attribute usage and costs to the tenant that generated them.
- Design configurable plan limits, quotas, and rate limits per workspace.
- Prevent one tenant's excessive usage from degrading service for all other tenants.
- Provide platform-level aggregate metrics without exposing another client's private business data.

## 7. Scalability and reliability

- Scale shared services horizontally where appropriate; do not create one deployment per client by default.
- Keep workspace boundaries explicit in database schemas, indexes, queues, caches, and observability.
- Any cache key containing tenant data must include the workspace ID (and any required resource identity).
- Make retries and background processing idempotent where possible.
- Add monitoring for latency, failures, usage, abuse, and tenant-specific resource consumption.
- Plan for hundreds and thousands of clients without weakening isolation.

## 8. Required engineering checks

Before merging any feature that touches tenant data, verify:

1. Which workspace owns each input and record?
2. Is the workspace resolved from a trusted authenticated session or verified server-side resource?
3. Are all database reads and writes scoped to that workspace?
4. Can a user or widget alter an ID to access another workspace?
5. Can retrieved knowledge, memory, files, or conversation history cross tenant boundaries?
6. Are credentials and private data kept out of public responses and logs?
7. Is usage attributed to the correct workspace?
8. Are limits, validation, failure handling, and abuse controls in place?

**Release blocker:** Any confirmed cross-tenant data access, context leakage, or unscoped tenant operation must be treated as a critical security defect. Do not ship until fixed and regression-tested.

## 9. Product direction

**One platform. One shared AI engine. Many isolated business workspaces.**

Each business gets its own personalised assistant, knowledge, customer conversations, integrations, settings, and usage account while ColdCloud operates and scales the shared infrastructure.
