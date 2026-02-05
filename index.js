#!/usr/bin/env node

/**
 * Madden Analytics MCP Server (Read-Only, Secure)
 * 
 * SECURITY FEATURES:
 * - READ-ONLY: Only GET endpoints exposed — no POST/PUT/DELETE
 * - Credentials via environment variables (never hardcoded)
 * - Comprehensive audit logging to file
 * - Rate limiting (max requests per minute)
 * - Token auto-refresh with expiry tracking
 * - Page size caps to prevent runaway queries
 * 
 * SETUP:
 *   export MADDEN_ACCOUNT_ID="your-account-id"
 *   export MADDEN_API_KEY="your-api-key"
 *   export MADDEN_LOG_DIR="./logs"           # optional, defaults to ./logs
 *   export MADDEN_MAX_RPM="30"               # optional, defaults to 30
 *   export MADDEN_MAX_PAGE_SIZE="100"        # optional, defaults to 100
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import fs from "fs";
import path from "path";

// ─────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────

const BASE_URL = "https://api.maddenanalytics.com";
const ACCOUNT_ID = process.env.MADDEN_ACCOUNT_ID;
const API_KEY = process.env.MADDEN_API_KEY;
const LOG_DIR = process.env.MADDEN_LOG_DIR || "./logs";
const MAX_RPM = parseInt(process.env.MADDEN_MAX_RPM || "30", 10);
const MAX_PAGE_SIZE = parseInt(process.env.MADDEN_MAX_PAGE_SIZE || "100", 10);

// ─────────────────────────────────────────────────────────
// Startup validation
// ─────────────────────────────────────────────────────────

if (!ACCOUNT_ID || !API_KEY) {
  console.error(
    "❌ MADDEN_ACCOUNT_ID and MADDEN_API_KEY environment variables are required.\n" +
    "Set them before starting the MCP server:\n" +
    "  export MADDEN_ACCOUNT_ID='your-account-id'\n" +
    "  export MADDEN_API_KEY='your-api-key'"
  );
  process.exit(1);
}

// ─────────────────────────────────────────────────────────
// Audit Logger
// ─────────────────────────────────────────────────────────

class AuditLogger {
  constructor(logDir) {
    this.logDir = logDir;
    fs.mkdirSync(logDir, { recursive: true });
    this.logFile = path.join(logDir, `madden-mcp-${new Date().toISOString().split("T")[0]}.log`);
  }

  log(level, tool, message, details = {}) {
    const entry = {
      timestamp: new Date().toISOString(),
      level,
      tool,
      message,
      ...details,
    };
    const line = JSON.stringify(entry) + "\n";
    fs.appendFileSync(this.logFile, line);

    // Also log warnings/errors to stderr for visibility
    if (level === "WARN" || level === "ERROR") {
      console.error(`[${level}] ${tool}: ${message}`);
    }
  }

  info(tool, message, details) { this.log("INFO", tool, message, details); }
  warn(tool, message, details) { this.log("WARN", tool, message, details); }
  error(tool, message, details) { this.log("ERROR", tool, message, details); }
}

const logger = new AuditLogger(LOG_DIR);

// ─────────────────────────────────────────────────────────
// Rate Limiter
// ─────────────────────────────────────────────────────────

class RateLimiter {
  constructor(maxPerMinute) {
    this.maxPerMinute = maxPerMinute;
    this.requests = [];
  }

  check() {
    const now = Date.now();
    this.requests = this.requests.filter((t) => now - t < 60_000);
    if (this.requests.length >= this.maxPerMinute) {
      return false;
    }
    this.requests.push(now);
    return true;
  }

  remaining() {
    const now = Date.now();
    this.requests = this.requests.filter((t) => now - t < 60_000);
    return Math.max(0, this.maxPerMinute - this.requests.length);
  }
}

const rateLimiter = new RateLimiter(MAX_RPM);

// ─────────────────────────────────────────────────────────
// Auth Token Manager
// ─────────────────────────────────────────────────────────

let cachedToken = null;
let tokenExpiresAt = 0;

async function getToken() {
  // Refresh if expired or within 60s of expiry
  if (cachedToken && Date.now() < tokenExpiresAt - 60_000) {
    return cachedToken;
  }

  logger.info("auth", "Requesting new bearer token");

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
  cachedToken = data.token || data.Token || data.bearerToken;

  if (!cachedToken) {
    logger.error("auth", "No token in response", { responseKeys: Object.keys(data) });
    throw new Error("Auth response did not contain a token");
  }

  // Default to 55 min expiry if not specified (Madden tokens typically last 60 min)
  tokenExpiresAt = Date.now() + 55 * 60 * 1000;
  logger.info("auth", "Token acquired successfully");
  return cachedToken;
}

// ─────────────────────────────────────────────────────────
// Safe API Caller
// ─────────────────────────────────────────────────────────

async function safeGet(toolName, endpoint, queryParams = {}) {
  // Rate limit check
  if (!rateLimiter.check()) {
    const msg = `Rate limit exceeded (${MAX_RPM}/min). ${rateLimiter.remaining()} remaining.`;
    logger.warn(toolName, msg);
    return { error: true, message: msg };
  }

  // Cap page size
  if (queryParams.pageSize && queryParams.pageSize > MAX_PAGE_SIZE) {
    logger.warn(toolName, `pageSize capped from ${queryParams.pageSize} to ${MAX_PAGE_SIZE}`);
    queryParams.pageSize = MAX_PAGE_SIZE;
  }

  // Build URL
  const url = new URL(`${BASE_URL}${endpoint}`);
  for (const [key, value] of Object.entries(queryParams)) {
    if (value !== undefined && value !== null && value !== "") {
      url.searchParams.set(key, String(value));
    }
  }

  logger.info(toolName, `GET ${url.pathname}${url.search}`, { params: queryParams });

  try {
    const token = await getToken();
    const res = await fetch(url.toString(), {
      method: "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
    });

    if (!res.ok) {
      const body = await res.text();
      logger.error(toolName, `API error ${res.status}`, { body: body.slice(0, 500) });
      return { error: true, message: `API returned ${res.status}: ${body.slice(0, 300)}` };
    }

    const data = await res.json();

    // Log response summary (not full data for privacy)
    const summary = Array.isArray(data)
      ? `Returned ${data.length} items`
      : `Returned object with keys: ${Object.keys(data).join(", ")}`;
    logger.info(toolName, summary);

    return { error: false, data };
  } catch (err) {
    logger.error(toolName, `Request failed: ${err.message}`);
    return { error: true, message: `Request failed: ${err.message}` };
  }
}

// ─────────────────────────────────────────────────────────
// Helper: format tool response
// ─────────────────────────────────────────────────────────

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

// ─────────────────────────────────────────────────────────
// MCP Server Setup
// ─────────────────────────────────────────────────────────

const server = new McpServer({
  name: "madden-analytics",
  version: "1.0.0",
});

// ─── BRANDS ──────────────────────────────────────────────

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

server.tool(
  "get_brand",
  "Get a single brand by its ID.",
  {
    brandId: z.string().describe("The brand ID to retrieve"),
  },
  async ({ brandId }) => {
    return toolResponse(await safeGet("get_brand", `/v2/api/brands/${encodeURIComponent(brandId)}`));
  }
);

// ─── CATEGORIES ──────────────────────────────────────────

server.tool(
  "list_categories",
  "List all product categories for the account.",
  {},
  async () => {
    return toolResponse(await safeGet("list_categories", "/v2/api/categories"));
  }
);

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

// ─── PRODUCTS ────────────────────────────────────────────

server.tool(
  "list_products",
  "List all products in the Madden Analytics catalog. Returns product details including variants, brands, and categories.",
  {},
  async () => {
    return toolResponse(await safeGet("list_products", "/v2/api/products"));
  }
);

// ─── TRANSACTIONS ────────────────────────────────────────

server.tool(
  "list_transactions",
  "List transactions (orders) with filtering by status, type, channel, date range, and external IDs. Supports pagination.",
  {
    page: z.number().int().min(1).default(1).describe("Page number"),
    pageSize: z.number().int().min(1).max(MAX_PAGE_SIZE).default(10).describe("Results per page"),
    status: z.enum(["all", "processing", "completed", "cancelled"]).default("all").describe("Order status filter"),
    type: z.enum(["purchase", "return"]).optional().describe("Order type filter"),
    channel: z.enum(["d2c", "b2b"]).optional().describe("Sales channel filter"),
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

// ─── PURCHASE ORDERS ─────────────────────────────────────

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

server.tool(
  "get_latest_purchase_order",
  "Get the most recent purchase order in Madden.",
  {},
  async () => {
    return toolResponse(await safeGet("get_latest_purchase_order", "/v2/api/purchaseorders/latest"));
  }
);

// ─── DISTRIBUTION ORDERS ─────────────────────────────────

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

// ─── WAREHOUSES ──────────────────────────────────────────

server.tool(
  "list_warehouses",
  "List all warehouses for the account.",
  {},
  async () => {
    return toolResponse(await safeGet("list_warehouses", "/v2/api/warehouses"));
  }
);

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

// ─── STOCK LEVELS ────────────────────────────────────────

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

// ─── STORES ──────────────────────────────────────────────

server.tool(
  "list_stores",
  "List all stores for the account.",
  {},
  async () => {
    return toolResponse(await safeGet("list_stores", "/v2/api/stores"));
  }
);

// ─── STORE TRAFFIC EVENTS ────────────────────────────────

server.tool(
  "list_store_traffic_events",
  "List all store traffic events for the account.",
  {},
  async () => {
    return toolResponse(await safeGet("list_store_traffic_events", "/v2/api/storetrafficevents"));
  }
);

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

// ─── SERVER STATUS / HEALTH ──────────────────────────────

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
      toolsAvailable: 18,
      writeOperations: "BLOCKED — this server is read-only",
    };
    return { content: [{ type: "text", text: JSON.stringify(status, null, 2) }] };
  }
);

// ─────────────────────────────────────────────────────────
// Start Server
// ─────────────────────────────────────────────────────────

async function main() {
  logger.info("startup", "Madden Analytics MCP server starting", {
    mode: "READ-ONLY",
    maxRPM: MAX_RPM,
    maxPageSize: MAX_PAGE_SIZE,
    accountId: ACCOUNT_ID.slice(0, 4) + "****",
  });

  const transport = new StdioServerTransport();
  await server.connect(transport);

  logger.info("startup", "Server connected and ready via stdio");
}

main().catch((err) => {
  logger.error("startup", `Fatal: ${err.message}`);
  console.error("Fatal error:", err);
  process.exit(1);
});
