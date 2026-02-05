# Madden Analytics MCP Server (Read-Only)

A secure, read-only MCP (Model Context Protocol) server for the [Madden Analytics API](https://docs.maddenanalytics.com/). Designed to let Claude query your retail/inventory data safely — without any risk of modifying it.

## Security Features

| Feature | Details |
|---------|---------|
| **Read-only** | Only GET endpoints exposed. All POST/PUT/DELETE operations are blocked at the code level. |
| **Env-based credentials** | API keys are passed via environment variables — never hardcoded or logged. |
| **Audit logging** | Every API call logged to daily JSON log files with timestamps and parameters. |
| **Rate limiting** | Configurable max requests per minute (default: 30). |
| **Page size caps** | Prevents runaway queries from fetching entire databases (default max: 100). |
| **Token management** | Bearer tokens auto-refresh with 60s safety margin before expiry. |
| **Input validation** | All parameters validated via Zod schemas before API calls. |
| **URL encoding** | All path parameters properly encoded to prevent injection. |

## Available Tools (21 read-only tools)

### Brands
- `list_brands` — List brands with pagination and filtering
- `get_brand` — Get a single brand by ID

### Categories
- `list_categories` — List all product categories
- `get_category` — Get a single category by ID

### Products
- `list_products` — List all products in the catalog

### Transactions
- `list_transactions` — List orders with rich filtering (status, type, channel, date range)
- `get_transaction` — Get a specific transaction by external ID
- `get_latest_transaction` — Get the most recent transaction

### Purchase Orders
- `list_purchase_orders` — List POs with status and date filtering
- `get_purchase_order` — Get a specific PO by external number
- `get_latest_purchase_order` — Get the most recent PO

### Distribution Orders
- `list_distribution_orders` — List DOs with status filtering
- `get_distribution_order` — Get a full DO by external ID
- `list_open_distribution_orders` — List IDs of processing DOs

### Warehouses & Stock
- `list_warehouses` — List all warehouses
- `get_warehouse` — Get a specific warehouse
- `get_stock_levels` — Get stock levels for a warehouse

### Stores & Traffic
- `list_stores` — List all stores
- `list_store_traffic_events` — List traffic events
- `get_store_traffic_events` — Get events for a specific counter

### Utility
- `server_status` — Check server health, rate limits, and token status

## Setup

### 1. Prerequisites

- Node.js 18+
- A Madden Analytics account with API credentials

### 2. Install

```bash
git clone https://github.com/seabasst/madden-analytics-mcp.git
cd madden-analytics-mcp
npm install
```

### 3. Configure Environment Variables

```bash
# Required
export MADDEN_ACCOUNT_ID="your-account-id"
export MADDEN_API_KEY="your-api-key"

# Optional
export MADDEN_LOG_DIR="./logs"      # Default: ./logs
export MADDEN_MAX_RPM="30"          # Max requests per minute (default: 30)
export MADDEN_MAX_PAGE_SIZE="100"   # Max page size cap (default: 100)
```

> **IMPORTANT**: Ask Madden for a **read-only API key** if available. This adds a second layer of protection beyond the code-level restrictions.

### 4. Test

```bash
node index.js
# Server communicates via stdin/stdout (stdio transport)
# Check logs/ directory for audit logs
```

## Claude Desktop Configuration

Add this to your `claude_desktop_config.json`:

**macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
**Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "madden-analytics": {
      "command": "node",
      "args": ["/absolute/path/to/madden-analytics-mcp/index.js"],
      "env": {
        "MADDEN_ACCOUNT_ID": "your-account-id",
        "MADDEN_API_KEY": "your-api-key",
        "MADDEN_LOG_DIR": "/absolute/path/to/logs",
        "MADDEN_MAX_RPM": "30",
        "MADDEN_MAX_PAGE_SIZE": "100"
      }
    }
  }
}
```

## Claude Code Configuration

```bash
# Add to your Claude Code MCP config
claude mcp add madden-analytics \
  --command "node" \
  --args "/absolute/path/to/madden-analytics-mcp/index.js" \
  --env MADDEN_ACCOUNT_ID=your-account-id \
  --env MADDEN_API_KEY=your-api-key
```

## Audit Logs

Logs are written to daily JSON files in the configured log directory:

```
logs/madden-mcp-2026-02-05.log
```

Each line is a JSON object:

```json
{
  "timestamp": "2026-02-05T14:30:00.000Z",
  "level": "INFO",
  "tool": "list_transactions",
  "message": "GET /v2/api/transactions?page=1&pageSize=10&status=completed",
  "params": { "page": 1, "pageSize": 10, "status": "completed" }
}
```

## What's Intentionally NOT Included

These endpoints exist in the Madden API but are **deliberately excluded** to keep this server safe:

- Create/Update/Delete Products
- Create/Update Transactions
- Create/Update/Delete Purchase Orders
- Create/Update/Delete Distribution Orders
- Set Stock Levels
- Create/Update/Delete Stores
- Create/Update/Delete Warehouses
- Create Store Traffic Events
- Create Transaction Shipments

## Recommendations for Production

1. **Request a read-only API key from Madden** — best defense is permissions at the API level
2. **Rotate API keys regularly** — update env vars when you do
3. **Monitor audit logs** — set up alerts for ERROR-level entries
4. **Review GDPR compliance** — transaction/order data flows through Claude's context window
5. **Keep page sizes reasonable** — large datasets in context windows burn tokens fast

## License

MIT
