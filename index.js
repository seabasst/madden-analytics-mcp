#!/usr/bin/env node

/**
 * ═══════════════════════════════════════════════════════════════════════════
 * MADDEN ANALYTICS MCP SERVER (Read-Only, Secure)
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * A Model Context Protocol (MCP) server that provides Claude with secure,
 * read-only access to the Madden Analytics retail/inventory API.
 *
 * @author Kiri Media
 * @license MIT
 * @version 1.0.0
 * @see https://docs.maddenanalytics.com/ - Madden Analytics API documentation
 * @see https://modelcontextprotocol.io/ - MCP specification
 *
 * ───────────────────────────────────────────────────────────────────────────
 * SECURITY FEATURES
 * ───────────────────────────────────────────────────────────────────────────
 *
 * 1. READ-ONLY ENFORCEMENT
 *    - Only GET endpoints are exposed
 *    - No POST, PUT, DELETE, or PATCH operations
 *    - Write operations are blocked at the code level, not just API permissions
 *
 * 2. CREDENTIAL SECURITY
 *    - API credentials passed via environment variables (never hardcoded)
 *    - Credentials validated at startup before server begins
 *    - Account ID is partially masked in logs for privacy
 *
 * 3. AUDIT LOGGING
 *    - Every API call logged to daily JSON files
 *    - Includes timestamp, tool name, parameters, and response summary
 *    - Warnings and errors also output to stderr for visibility
 *
 * 4. RATE LIMITING
 *    - Configurable max requests per minute (default: 30)
 *    - Rolling window algorithm prevents API abuse
 *    - Rate limit status available via server_status tool
 *
 * 5. TOKEN MANAGEMENT
 *    - Bearer tokens automatically refreshed before expiry
 *    - 60-second safety margin prevents mid-request expiration
 *    - Token status visible via server_status tool
 *
 * 6. INPUT VALIDATION
 *    - All parameters validated via Zod schemas
 *    - Page sizes capped to prevent runaway queries
 *    - URL path parameters properly encoded to prevent injection
 *
 * ───────────────────────────────────────────────────────────────────────────
 * SETUP
 * ───────────────────────────────────────────────────────────────────────────
 *
 * Required environment variables:
 *   export MADDEN_ACCOUNT_ID="your-account-id"
 *   export MADDEN_API_KEY="your-api-key"
 *
 * Optional environment variables:
 *   export MADDEN_LOG_DIR="./logs"           # Log directory (default: ./logs)
 *   export MADDEN_MAX_RPM="30"               # Max requests/min (default: 30)
 *   export MADDEN_MAX_PAGE_SIZE="100"        # Max page size (default: 100)
 *
 * ───────────────────────────────────────────────────────────────────────────
 * USAGE WITH CLAUDE DESKTOP
 * ───────────────────────────────────────────────────────────────────────────
 *
 * Add to your claude_desktop_config.json:
 *
 * {
 *   "mcpServers": {
 *     "madden-analytics": {
 *       "command": "node",
 *       "args": ["/path/to/madden-analytics-mcp/index.js"],
 *       "env": {
 *         "MADDEN_ACCOUNT_ID": "your-account-id",
 *         "MADDEN_API_KEY": "your-api-key"
 *       }
 *     }
 *   }
 * }
 *
 * ───────────────────────────────────────────────────────────────────────────
 * AVAILABLE TOOLS (21 read-only tools)
 * ───────────────────────────────────────────────────────────────────────────
 *
 * Brands:           list_brands, get_brand
 * Categories:       list_categories, get_category
 * Products:         list_products
 * Transactions:     list_transactions, get_transaction, get_latest_transaction
 * Purchase Orders:  list_purchase_orders, get_purchase_order, get_latest_purchase_order
 * Distribution:     list_distribution_orders, get_distribution_order, list_open_distribution_orders
 * Warehouses:       list_warehouses, get_warehouse, get_stock_levels
 * Stores:           list_stores, list_store_traffic_events, get_store_traffic_events
 * Utility:          server_status
 *
 * ═══════════════════════════════════════════════════════════════════════════
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import fs from "fs";
import path from "path";

// ═══════════════════════════════════════════════════════════════════════════
// CONFIGURATION
// ═══════════════════════════════════════════════════════════════════════════

/** Madden Analytics API base URL */
const BASE_URL = "https://api.maddenanalytics.com";

/** Account ID from environment (required) */
const ACCOUNT_ID = process.env.MADDEN_ACCOUNT_ID;

/** API key from environment (required) */
const API_KEY = process.env.MADDEN_API_KEY;

/** Directory for audit log files */
const LOG_DIR = process.env.MADDEN_LOG_DIR || "./logs";

/** Maximum API requests allowed per minute */
const MAX_RPM = parseInt(process.env.MADDEN_MAX_RPM || "30", 10);

/** Maximum page size for paginated requests (prevents runaway queries) */
const MAX_PAGE_SIZE = parseInt(process.env.MADDEN_MAX_PAGE_SIZE || "100", 10);

// ═══════════════════════════════════════════════════════════════════════════
// STARTUP VALIDATION
// ═══════════════════════════════════════════════════════════════════════════

// Fail fast if credentials are missing - better than cryptic errors later
if (!ACCOUNT_ID || !API_KEY) {
  console.error(
    "❌ MADDEN_ACCOUNT_ID and MADDEN_API_KEY environment variables are required.\n" +
    "Set them before starting the MCP server:\n" +
    "  export MADDEN_ACCOUNT_ID='your-account-id'\n" +
    "  export MADDEN_API_KEY='your-api-key'"
  );
  process.exit(1);
}

// ═══════════════════════════════════════════════════════════════════════════
// AUDIT LOGGER
// ═══════════════════════════════════════════════════════════════════════════

/**
 * AuditLogger - Writes structured JSON logs for every API operation.
 *
 * Creates daily log files with ISO date format (e.g., madden-mcp-2026-02-06.log).
 * Each line is a complete JSON object for easy parsing and analysis.
 *
 * Log levels:
 * - INFO:  Successful operations and routine events
 * - WARN:  Rate limits, page size caps, recoverable issues
 * - ERROR: API failures, auth problems, exceptions
 *
 * @example
 * const logger = new AuditLogger("./logs");
 * logger.info("list_brands", "GET /v2/api/brands", { page: 1 });
 */
class AuditLogger {
  /**
   * Create a new audit logger.
   * @param {string} logDir - Directory path for log files (created if missing)
   */
  constructor(logDir) {
    this.logDir = logDir;
    // Ensure log directory exists (recursive handles nested paths)
    fs.mkdirSync(logDir, { recursive: true });
    // Daily log file rotation via date-based naming
    this.logFile = path.join(logDir, `madden-mcp-${new Date().toISOString().split("T")[0]}.log`);
  }

  /**
   * Write a log entry to the daily log file.
   * @param {string} level - Log level (INFO, WARN, ERROR)
   * @param {string} tool - Tool name that generated this log
   * @param {string} message - Human-readable description
   * @param {Object} details - Additional structured data
   */
  log(level, tool, message, details = {}) {
    const entry = {
      timestamp: new Date().toISOString(),
      level,
      tool,
      message,
      ...details,
    };
    const line = JSON.stringify(entry) + "\n";
    // Synchronous write ensures logs are persisted even on crash
    fs.appendFileSync(this.logFile, line);

    // Also output warnings/errors to stderr for immediate visibility
    if (level === "WARN" || level === "ERROR") {
      console.error(`[${level}] ${tool}: ${message}`);
    }
  }

  /** Log an informational message */
  info(tool, message, details) { this.log("INFO", tool, message, details); }

  /** Log a warning (recoverable issue) */
  warn(tool, message, details) { this.log("WARN", tool, message, details); }

  /** Log an error (operation failed) */
  error(tool, message, details) { this.log("ERROR", tool, message, details); }
}

/** Global logger instance */
const logger = new AuditLogger(LOG_DIR);

// ═══════════════════════════════════════════════════════════════════════════
// RATE LIMITER
// ═══════════════════════════════════════════════════════════════════════════

/**
 * RateLimiter - Enforces maximum requests per minute using a rolling window.
 *
 * Uses a simple but effective algorithm:
 * - Tracks timestamps of all requests in the last 60 seconds
 * - Filters out expired timestamps on each check
 * - Blocks new requests when limit is reached
 *
 * This protects both the Madden API and prevents runaway Claude queries.
 *
 * @example
 * const limiter = new RateLimiter(30);
 * if (limiter.check()) {
 *   // Request allowed, proceed
 * } else {
 *   // Rate limited, wait or reject
 * }
 */
class RateLimiter {
  /**
   * Create a new rate limiter.
   * @param {number} maxPerMinute - Maximum requests allowed per 60-second window
   */
  constructor(maxPerMinute) {
    this.maxPerMinute = maxPerMinute;
    /** @type {number[]} Array of request timestamps (milliseconds) */
    this.requests = [];
  }

  /**
   * Check if a new request is allowed and record it if so.
   * @returns {boolean} True if request is allowed, false if rate limited
   */
  check() {
    const now = Date.now();
    // Remove timestamps older than 60 seconds
    this.requests = this.requests.filter((t) => now - t < 60_000);
    if (this.requests.length >= this.maxPerMinute) {
      return false; // Rate limit exceeded
    }
    this.requests.push(now);
    return true; // Request allowed
  }

  /**
   * Get the number of requests remaining in the current window.
   * @returns {number} Remaining requests allowed
   */
  remaining() {
    const now = Date.now();
    this.requests = this.requests.filter((t) => now - t < 60_000);
    return Math.max(0, this.maxPerMinute - this.requests.length);
  }
}

/** Global rate limiter instance */
const rateLimiter = new RateLimiter(MAX_RPM);

// ═══════════════════════════════════════════════════════════════════════════
// AUTH TOKEN MANAGER
// ═══════════════════════════════════════════════════════════════════════════

/** Cached bearer token from Madden API */
let cachedToken = null;

/** Token expiration timestamp (milliseconds since epoch) */
let tokenExpiresAt = 0;

/**
 * Get a valid bearer token, refreshing if necessary.
 *
 * Token lifecycle:
 * 1. Check if cached token exists and is not near expiry
 * 2. If valid, return cached token (no API call)
 * 3. If expired/missing, request new token from /v2/api/auth
 * 4. Cache new token with 55-minute expiry (tokens last ~60 min)
 *
 * The 60-second safety margin prevents tokens from expiring mid-request.
 *
 * @returns {Promise<string>} Valid bearer token
 * @throws {Error} If authentication fails
 */
async function getToken() {
  // Return cached token if valid and not within 60s of expiry
  if (cachedToken && Date.now() < tokenExpiresAt - 60_000) {
    return cachedToken;
  }

  logger.info("auth", "Requesting new bearer token");

  // Request new token from Madden auth endpoint
  const res = await fetch(`${BASE_URL}/v2/api/auth`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ accountID: ACCOUNT_ID, apiKey: API_KEY }),
  });

  if (!res.ok) {
    const body = await res.text();
    logger.error("auth", "Token request failed", { status: res.status, body });
    throw new Error(`Auth failed (${res.status}): ${body}`);
  }

  const data = await res.json();

  // Handle different response formats (API may use different key names)
  cachedToken = data.token || data.Token || data.bearerToken;

  if (!cachedToken) {
    logger.error("auth", "No token in response", { responseKeys: Object.keys(data) });
    throw new Error("Auth response did not contain a token");
  }

  // Set expiry to 55 minutes (Madden tokens typically last 60 min)
  tokenExpiresAt = Date.now() + 55 * 60 * 1000;
  logger.info("auth", "Token acquired successfully");
  return cachedToken;
}

// ═══════════════════════════════════════════════════════════════════════════
// SAFE API CALLER
// ═══════════════════════════════════════════════════════════════════════════

/**
 * Execute a safe, rate-limited GET request to the Madden API.
 *
 * This is the core function that all tools use to access the API.
 * It enforces all security measures:
 *
 * 1. Rate limiting - Blocks if too many requests
 * 2. Page size caps - Prevents fetching entire databases
 * 3. Authentication - Automatically handles token refresh
 * 4. Error handling - Catches and logs all failures
 * 5. Audit logging - Records every request
 *
 * @param {string} toolName - Name of the calling tool (for logging)
 * @param {string} endpoint - API endpoint path (e.g., "/v2/api/brands")
 * @param {Object} queryParams - Query parameters to include
 * @returns {Promise<{error: boolean, data?: any, message?: string}>}
 */
async function safeGet(toolName, endpoint, queryParams = {}) {
  // SECURITY: Check rate limit before proceeding
  if (!rateLimiter.check()) {
    const msg = `Rate limit exceeded (${MAX_RPM}/min). ${rateLimiter.remaining()} remaining.`;
    logger.warn(toolName, msg);
    return { error: true, message: msg };
  }

  // SECURITY: Cap page size to prevent runaway queries
  if (queryParams.pageSize && queryParams.pageSize > MAX_PAGE_SIZE) {
    logger.warn(toolName, `pageSize capped from ${queryParams.pageSize} to ${MAX_PAGE_SIZE}`);
    queryParams.pageSize = MAX_PAGE_SIZE;
  }

  // Build URL with properly encoded query parameters
  const url = new URL(`${BASE_URL}${endpoint}`);
  for (const [key, value] of Object.entries(queryParams)) {
    // Skip undefined, null, and empty string values
    if (value !== undefined && value !== null && value !== "") {
      url.searchParams.set(key, String(value));
    }
  }

  // Log the request (parameters included for audit trail)
  logger.info(toolName, `GET ${url.pathname}${url.search}`, { params: queryParams });

  try {
    // Get valid token (may trigger refresh)
    const token = await getToken();

    // Execute the GET request (READ-ONLY - never POST/PUT/DELETE)
    const res = await fetch(url.toString(), {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
    });

    // Handle non-success responses
    if (!res.ok) {
      const body = await res.text();
      // Truncate body in logs to prevent huge error messages
      logger.error(toolName, `API error ${res.status}`, { body: body.slice(0, 500) });
      return { error: true, message: `API returned ${res.status}: ${body.slice(0, 300)}` };
    }

    const data = await res.json();

    // Log response summary (not full data, for privacy and log size)
    const summary = Array.isArray(data)
      ? `Returned ${data.length} items`
      : `Returned object with keys: ${Object.keys(data).join(", ")}`;
    logger.info(toolName, summary);

    return { error: false, data };
  } catch (err) {
    // Catch network errors, JSON parse errors, etc.
    logger.error(toolName, `Request failed: ${err.message}`);
    return { error: true, message: `Request failed: ${err.message}` };
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// TOOL RESPONSE FORMATTER
// ═══════════════════════════════════════════════════════════════════════════

/**
 * Format an API result as an MCP tool response.
 *
 * Standardizes the response format for all tools:
 * - Errors: Returns warning message with isError flag
 * - Success: Returns pretty-printed JSON data
 *
 * @param {{error: boolean, data?: any, message?: string}} result - API result
 * @returns {Object} MCP-formatted tool response
 */
function toolResponse(result) {
  if (result.error) {
    return {
      content: [{ type: "text", text: `⚠️ Error: ${result.message}` }],
      isError: true,
    };
  }
  return {
    content: [{ type: "text", text: JSON.stringify(result.data, null, 2) }],
  };
}

// ═══════════════════════════════════════════════════════════════════════════
// MCP SERVER SETUP
// ═══════════════════════════════════════════════════════════════════════════

/**
 * MCP Server instance.
 *
 * Configured with:
 * - name: "madden-analytics" (shown in Claude's tool list)
 * - version: "1.0.0"
 */
const server = new McpServer({
  name: "madden-analytics",
  version: "1.0.0",
});

// ═══════════════════════════════════════════════════════════════════════════
// TOOL DEFINITIONS
// ═══════════════════════════════════════════════════════════════════════════
//
// Each tool follows the same pattern:
// 1. Name - Unique identifier (snake_case)
// 2. Description - Human-readable explanation for Claude
// 3. Schema - Zod schema defining parameters and validation
// 4. Handler - Async function that calls safeGet and returns formatted response
//
// All tools are READ-ONLY. Write operations are deliberately not implemented.
// ═══════════════════════════════════════════════════════════════════════════

// ─── BRANDS ────────────────────────────────────────────────────────────────

/**
 * List all brands with optional filtering and pagination.
 * Brands represent product manufacturers or labels in the catalog.
 */
server.tool(
  "list_brands",
  "List all brands associated with the Madden Analytics account. Supports pagination and filtering by name or ID.",
  {
    page: z.number().int().min(1).default(1).describe("Page number (starts at 1)"),
    pageSize: z.number().int().min(1).max(MAX_PAGE_SIZE).default(10).describe("Results per page"),
    name: z.string().optional().describe("Filter by brand name"),
    id: z.string().optional().describe("Filter by brand ID"),
  },
  async ({ page, pageSize, name, id }) => {
    return toolResponse(await safeGet("list_brands", "/v2/api/brands", { page, pageSize, name, id }));
  }
);

/**
 * Get a single brand by its unique identifier.
 */
server.tool(
  "get_brand",
  "Get a single brand by its ID.",
  {
    brandId: z.string().describe("The brand ID to retrieve"),
  },
  async ({ brandId }) => {
    // SECURITY: encodeURIComponent prevents path traversal attacks
    return toolResponse(await safeGet("get_brand", `/v2/api/brands/${encodeURIComponent(brandId)}`));
  }
);

// ─── CATEGORIES ────────────────────────────────────────────────────────────

/**
 * List all product categories.
 * Categories organize products into hierarchical groups.
 */
server.tool(
  "list_categories",
  "List all product categories for the account.",
  {},
  async () => {
    return toolResponse(await safeGet("list_categories", "/v2/api/categories"));
  }
);

/**
 * Get a single category by its unique identifier.
 */
server.tool(
  "get_category",
  "Get a single category by its ID.",
  {
    categoryId: z.string().describe("The category ID to retrieve"),
  },
  async ({ categoryId }) => {
    return toolResponse(await safeGet("get_category", `/v2/api/categories/${encodeURIComponent(categoryId)}`));
  }
);

// ─── PRODUCTS ──────────────────────────────────────────────────────────────

/**
 * List all products in the catalog.
 * Products include variants, brand associations, and category mappings.
 */
server.tool(
  "list_products",
  "List all products in the Madden Analytics catalog. Returns product details including variants, brands, and categories.",
  {},
  async () => {
    return toolResponse(await safeGet("list_products", "/v2/api/products"));
  }
);

// ─── TRANSACTIONS ──────────────────────────────────────────────────────────

/**
 * List transactions (orders) with comprehensive filtering.
 * Transactions represent sales orders, returns, and their line items.
 */
server.tool(
  "list_transactions",
  "List transactions (orders) with filtering by status, type, channel, date range, and external IDs. Supports pagination.",
  {
    page: z.number().int().min(1).default(1).describe("Page number"),
    pageSize: z.number().int().min(1).max(MAX_PAGE_SIZE).default(10).describe("Results per page"),
    status: z.enum(["all", "processing", "completed", "cancelled"]).default("all").describe("Order status filter"),
    type: z.enum(["purchase", "return"]).optional().describe("Order type filter"),
    channel: z.enum(["d2c", "b2b"]).optional().describe("Sales channel filter (d2c=direct-to-consumer, b2b=business-to-business)"),
    externalid: z.string().optional().describe("Filter by external order ID"),
    externalrowid: z.string().optional().describe("Filter by external row ID"),
    from: z.string().optional().describe("Start date (ISO 8601 format, inclusive)"),
    to: z.string().optional().describe("End date (ISO 8601 format, exclusive)"),
    global: z.string().optional().describe("Set to 'true' to include transactions from all API key origins"),
  },
  async (params) => {
    return toolResponse(await safeGet("list_transactions", "/v2/api/transactions", params));
  }
);

/**
 * Get a specific transaction by its external ID.
 */
server.tool(
  "get_transaction",
  "Get a specific transaction by its external transaction ID.",
  {
    externalTransactionID: z.string().describe("The external transaction ID"),
    type: z.enum(["purchase", "return"]).optional().describe("Filter by order type"),
    channel: z.enum(["d2c", "b2b"]).optional().describe("Filter by channel"),
  },
  async ({ externalTransactionID, type, channel }) => {
    return toolResponse(
      await safeGet("get_transaction", `/v2/api/transactions/${encodeURIComponent(externalTransactionID)}`, { type, channel })
    );
  }
);

/**
 * Get the most recently created transaction.
 * Useful for checking latest order activity.
 */
server.tool(
  "get_latest_transaction",
  "Get the most recent transaction in Madden.",
  {
    sort: z.enum(["date", "externalid"]).optional().describe("Sort by date or external ID"),
    type: z.enum(["purchase", "return"]).optional().describe("Filter by order type"),
    channel: z.enum(["d2c", "b2b"]).optional().describe("Filter by channel"),
  },
  async (params) => {
    return toolResponse(await safeGet("get_latest_transaction", "/v2/api/transactions/latest", params));
  }
);

// ─── PURCHASE ORDERS ───────────────────────────────────────────────────────

/**
 * List purchase orders (POs) with filtering.
 * POs represent orders placed with suppliers for inventory replenishment.
 */
server.tool(
  "list_purchase_orders",
  "List purchase orders with filtering by status and date range. Supports pagination.",
  {
    page: z.number().int().min(1).default(1).describe("Page number"),
    pageSize: z.number().int().min(1).max(MAX_PAGE_SIZE).default(10).describe("Results per page"),
    status: z.enum(["all", "processing"]).default("all").describe("Delivery status filter"),
    from: z.string().optional().describe("Start date (ISO 8601 format, inclusive)"),
    to: z.string().optional().describe("End date (ISO 8601 format, exclusive)"),
    global: z.string().optional().describe("Set to 'true' to include from all API key origins"),
  },
  async (params) => {
    return toolResponse(await safeGet("list_purchase_orders", "/v2/api/purchaseorders", params));
  }
);

/**
 * Get a specific purchase order by its external number.
 */
server.tool(
  "get_purchase_order",
  "Get a specific purchase order by its external purchase number.",
  {
    externalPurchaseNo: z.string().describe("The external purchase order number"),
  },
  async ({ externalPurchaseNo }) => {
    return toolResponse(
      await safeGet("get_purchase_order", `/v2/api/purchaseorders/${encodeURIComponent(externalPurchaseNo)}`)
    );
  }
);

/**
 * Get the most recently created purchase order.
 */
server.tool(
  "get_latest_purchase_order",
  "Get the most recent purchase order in Madden.",
  {},
  async () => {
    return toolResponse(await safeGet("get_latest_purchase_order", "/v2/api/purchaseorders/latest"));
  }
);

// ─── DISTRIBUTION ORDERS ───────────────────────────────────────────────────

/**
 * List distribution orders (DOs) with status filtering.
 * DOs represent internal stock movements between warehouses/stores.
 */
server.tool(
  "list_distribution_orders",
  "List distribution orders with filtering by status. Supports pagination.",
  {
    page: z.number().int().min(1).default(1).describe("Page number"),
    pageSize: z.number().int().min(1).max(MAX_PAGE_SIZE).default(10).describe("Results per page"),
    status: z.enum(["CANCELLED", "PROCESSING", "ALLOCATED", "IN TRANSIT", "COMPLETED"]).optional().describe("Status filter"),
  },
  async (params) => {
    return toolResponse(await safeGet("list_distribution_orders", "/v2/api/distributionorders", params));
  }
);

/**
 * Get a full distribution order by its external ID.
 */
server.tool(
  "get_distribution_order",
  "Get a full distribution order by its external distribution order ID.",
  {
    id: z.string().describe("External Distribution Order ID"),
  },
  async ({ id }) => {
    return toolResponse(
      await safeGet("get_distribution_order", `/v2/api/distributionorders/${encodeURIComponent(id)}`)
    );
  }
);

/**
 * List IDs of all currently processing distribution orders.
 * Useful for monitoring orders in transit.
 */
server.tool(
  "list_open_distribution_orders",
  "List IDs of all open (processing) distribution orders.",
  {
    page: z.number().int().min(1).default(1).describe("Page number"),
    pageSize: z.number().int().min(1).max(MAX_PAGE_SIZE).default(10).describe("Results per page"),
  },
  async (params) => {
    return toolResponse(await safeGet("list_open_distribution_orders", "/v2/api/distributionorders/processing", params));
  }
);

// ─── WAREHOUSES ────────────────────────────────────────────────────────────

/**
 * List all warehouses.
 * Warehouses are storage locations for inventory.
 */
server.tool(
  "list_warehouses",
  "List all warehouses for the account.",
  {},
  async () => {
    return toolResponse(await safeGet("list_warehouses", "/v2/api/warehouses"));
  }
);

/**
 * Get a specific warehouse by its external ID.
 */
server.tool(
  "get_warehouse",
  "Get a specific warehouse by its external warehouse ID.",
  {
    externalWarehouseID: z.string().describe("External Warehouse ID"),
  },
  async ({ externalWarehouseID }) => {
    return toolResponse(
      await safeGet("get_warehouse", `/v2/api/warehouses/${encodeURIComponent(externalWarehouseID)}`)
    );
  }
);

// ─── STOCK LEVELS ──────────────────────────────────────────────────────────

/**
 * Get current stock levels for a specific warehouse.
 * Returns inventory quantities by product/variant.
 */
server.tool(
  "get_stock_levels",
  "Get current stock levels for a specific warehouse.",
  {
    externalWarehouseID: z.string().describe("External Warehouse ID"),
  },
  async ({ externalWarehouseID }) => {
    return toolResponse(
      await safeGet("get_stock_levels", `/v2/api/warehouses/${encodeURIComponent(externalWarehouseID)}/stock`)
    );
  }
);

// ─── STORES ────────────────────────────────────────────────────────────────

/**
 * List all stores.
 * Stores are retail locations that sell products to customers.
 */
server.tool(
  "list_stores",
  "List all stores for the account.",
  {},
  async () => {
    return toolResponse(await safeGet("list_stores", "/v2/api/stores"));
  }
);

// ─── STORE TRAFFIC EVENTS ──────────────────────────────────────────────────

/**
 * List all store traffic events.
 * Traffic events track customer foot traffic in stores.
 */
server.tool(
  "list_store_traffic_events",
  "List all store traffic events for the account.",
  {},
  async () => {
    return toolResponse(await safeGet("list_store_traffic_events", "/v2/api/storetrafficevents"));
  }
);

/**
 * Get traffic events for a specific traffic counter.
 */
server.tool(
  "get_store_traffic_events",
  "Get store traffic events for a specific traffic counter.",
  {
    storeTrafficCounterID: z.string().describe("Store Traffic Counter ID"),
  },
  async ({ storeTrafficCounterID }) => {
    return toolResponse(
      await safeGet("get_store_traffic_events", `/v2/api/storetrafficevents/${encodeURIComponent(storeTrafficCounterID)}`)
    );
  }
);

// ─── SERVER STATUS / HEALTH ────────────────────────────────────────────────

/**
 * Check MCP server status and health.
 *
 * Returns:
 * - Server name and version
 * - Mode (always READ-ONLY)
 * - Rate limit status
 * - Token validity
 * - Log file location
 * - Available tools count
 */
server.tool(
  "server_status",
  "Check the MCP server status including rate limit remaining, token status, and configuration.",
  {},
  async () => {
    const tokenValid = cachedToken && Date.now() < tokenExpiresAt;
    const status = {
      server: "madden-analytics-mcp",
      version: "1.0.0",
      mode: "READ-ONLY",
      rateLimitRemaining: rateLimiter.remaining(),
      rateLimitMax: MAX_RPM,
      maxPageSize: MAX_PAGE_SIZE,
      tokenValid,
      tokenExpiresIn: tokenValid ? `${Math.round((tokenExpiresAt - Date.now()) / 60000)} minutes` : "expired/none",
      logFile: logger.logFile,
      toolsAvailable: 21,
      writeOperations: "BLOCKED — this server is read-only",
    };
    return { content: [{ type: "text", text: JSON.stringify(status, null, 2) }] };
  }
);

// ═══════════════════════════════════════════════════════════════════════════
// SERVER STARTUP
// ═══════════════════════════════════════════════════════════════════════════

/**
 * Main entry point - starts the MCP server.
 *
 * Uses stdio transport for communication with Claude Desktop/Code.
 * Logs startup event with configuration summary.
 */
async function main() {
  logger.info("startup", "Madden Analytics MCP server starting", {
    mode: "READ-ONLY",
    maxRPM: MAX_RPM,
    maxPageSize: MAX_PAGE_SIZE,
    // Mask account ID for security (only show first 4 chars)
    accountId: ACCOUNT_ID.slice(0, 4) + "****",
  });

  // Connect via stdio (standard input/output)
  const transport = new StdioServerTransport();
  await server.connect(transport);

  logger.info("startup", "Server connected and ready via stdio");
}

// Start the server, handle fatal errors gracefully
main().catch((err) => {
  logger.error("startup", `Fatal: ${err.message}`);
  console.error("Fatal error:", err);
  process.exit(1);
});
