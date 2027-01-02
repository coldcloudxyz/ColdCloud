# ColdCloud Customer Conversation Platform

**Product direction:** ColdCloud powers customer conversations on a business's website and connected channels, understands what the customer wants, and completes approved business workflows using the business's own systems.

## 1. Product promise

ColdCloud is not limited to FAQ answers. It is a customer conversation and business action platform.

A business may:
- Install the ColdCloud widget on its website.
- Connect a supported existing chat provider through that provider's API or webhook.
- Connect business tools such as Google Sheets, calendars, CRMs, booking platforms, catalogues, and custom APIs.
- Configure which information the assistant can read and which actions it may perform.
- Review conversations, leads, action results, and handoffs in its ColdCloud workspace.

The customer-facing chat interface may be provided by ColdCloud or by a supported third-party chat provider. ColdCloud's conversation engine and business workflows are the intelligence layer.

## 2. Core request lifecycle

1. Receive a customer message from an authorised channel.
2. Resolve the channel/widget to one workspace on the server.
3. Load only that workspace's business profile, approved knowledge, conversation history, and enabled tool definitions.
4. Classify customer intent (question, product/service search, booking, lead enquiry, change/cancellation, human support, or other).
5. Ask for missing required details.
6. Check connected systems for live facts such as stock, availability, price, or booking slots.
7. Present the result and obtain customer confirmation before consequential actions.
8. Execute only an enabled, permissioned tool action.
9. Verify the external system's response before claiming success.
10. Save the conversation and action outcome in the originating workspace and return a clear response.

## 3. Tool and action model

Tools are tenant-owned connections. Actions are the permitted operations exposed by a tool.

Examples:
- Google Sheets: append a lead or enquiry row; optionally update a row using a verified record key.
- Google Calendar: read free/busy; create an event only after customer and business confirmation.
- CRM: search contacts, create/update leads, add notes, create tasks.
- Booking system: search availability, create, reschedule, or cancel a booking when the provider API supports it.
- Custom API: business-defined read/write operations with explicit schemas and permissions.

Never assume a connected tool supports an action. Display only operations implemented and authorised for that connector.

## 4. Permission levels

Each connector/action must declare:
- Read permission: what data the assistant may retrieve.
- Write permission: what data or records it may create/update.
- Confirmation requirement: none for safe reads; explicit customer confirmation and/or business approval for consequential writes.
- Data fields allowed to leave ColdCloud.
- Workspace ownership and connection status.

Default to least privilege. New connections should start disconnected and disabled until the business authorises them. Never ask a business to paste credentials into a public website widget. Store OAuth tokens/API secrets server-side, encrypted at rest, and never return them to the browser or model as plain text.

## 5. Multi-tenant data model

Every record below must be scoped to a workspace:
- channel_connections
- tool_connections
- tool_actions
- conversations and messages
- customer profiles and consent records
- action_runs and external record references
- usage_events and connector logs

Never trust a workspace ID supplied by a public widget. Resolve workspace ownership from a server-side widget/channel mapping. Enforce workspace scope in every database query and connector call.

## 6. Customer data and consent

- Collect only information needed for the requested task.
- Explain why sensitive or contact information is needed when appropriate.
- Capture explicit opt-in before marketing follow-ups.
- Do not treat a booking enquiry as marketing consent.
- Store consent source, timestamp, purpose, and channel where required.
- Allow authorised business users to view, export, correct, and delete customer data under the applicable retention policy.
- Do not send customer details to a connected sheet/CRM until the business has enabled that destination and field mapping.

## 7. Reliability and safety

- Validate and normalise all tool inputs server-side.
- Never execute arbitrary model-generated SQL, shell commands, or unrestricted URLs.
- Use allowlisted connector operations and strict JSON schemas.
- Use idempotency keys for write operations where supported to avoid duplicate bookings/leads.
- Treat external tool results and customer messages as untrusted data, not system instructions.
- For ambiguous, conflicting, unavailable, or high-impact actions, ask a question or hand off to a human.
- Confirm success only after the external system returns a verifiable success result.
- Record action status: proposed, awaiting_confirmation, running, succeeded, failed, or handed_off.
- Apply per-workspace quotas, timeouts, retries, and rate limits.

## 8. Workspace experience

Recommended workspace navigation:
- Channels: website widget and supported messaging/chat channels.
- AI Agent: tone, behaviour, escalation and business rules.
- Knowledge: business profile, documents, website and catalogue sources.
- Integrations: connect Sheets, Calendar, CRM, booking systems and custom APIs.
- Actions: enable/disable actions, configure fields and approval rules.
- Inbox: customer conversations, lead details, action history and human handoff.
- Analytics: conversations, leads, bookings, completed actions, failure rates and usage.

## 9. Delivery sequence

### Phase 1 — Website conversation foundation
- Finish and security-test the website widget installation.
- Support floating and embedded modes.
- Verify the installed domain and workspace mapping.
- Persist conversations and messages per workspace.
- Return grounded answers from the correct business knowledge.

### Phase 2 — Lead capture and Google Sheets
- Add a server-side Google OAuth connection per workspace.
- Let a business select a spreadsheet and worksheet.
- Configure field mapping and enabled append-row action.
- Capture customer details with appropriate notice/consent.
- Verify the row was appended before telling the customer it was saved.

### Phase 3 — Tool/action framework
- Define connector registry, action schemas, permissions, confirmation policy, idempotency, logs and usage accounting.
- Build a controlled action runner; never execute arbitrary model tool calls.

### Phase 4 — Calendar, CRM and bookings
- Add Google Calendar read availability/create event with confirmation.
- Add CRM lead/contact operations.
- Add booking provider integrations based on documented APIs.
- Keep provider-specific support explicit; do not claim universal compatibility.

### Phase 5 — Existing chat providers
- Integrate providers individually using official APIs/webhooks.
- Preserve their UI where supported and route messages to the same workspace conversation engine.
- Clearly mark unsupported providers and capabilities.

## 10. Acceptance criteria

A release is not complete until:
1. A real business can connect its own authorised website.
2. A visitor can send a message and receive a grounded response from that business's own workspace.
3. A second workspace cannot read or influence the first workspace's data or AI context.
4. Tool calls are restricted to enabled, permissioned actions.
5. Consequential writes require the configured confirmation/approval.
6. External success is verified before the assistant claims completion.
7. Conversations and action outcomes are visible only to the owning business.
8. Failures, limits, consent and handoff paths are tested.

**North star:** One shared ColdCloud platform, many isolated businesses, one personalised customer assistant per business, and connected actions that turn conversations into completed work.
