#!/usr/bin/env node
"use strict";
var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    function adopt(value) { return value instanceof P ? value : new P(function (resolve) { resolve(value); }); }
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : adopt(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const index_js_1 = require("@modelcontextprotocol/sdk/server/index.js");
const stdio_js_1 = require("@modelcontextprotocol/sdk/server/stdio.js");
const types_js_1 = require("@modelcontextprotocol/sdk/types.js");
const axios_1 = __importDefault(require("axios"));
const dotenv_1 = __importDefault(require("dotenv"));
const zod_1 = require("zod");
const zod_to_json_schema_1 = require("zod-to-json-schema");
const fs_1 = __importDefault(require("fs"));
const path_1 = __importDefault(require("path"));
const os_1 = __importDefault(require("os"));
const form_data_1 = __importDefault(require("form-data"));
const url_1 = require("url");
dotenv_1.default.config({ path: path_1.default.resolve(__dirname, ".env") });
const MOBSF_URL = process.env.MOBSF_URL || "http://localhost:8000";
const MOBSF_API_KEY = process.env.MOBSF_API_KEY;
const TMP_LOG = path_1.default.join(os_1.default.tmpdir(), "mcp-mobsf.log");
function log(msg) {
    const entry = `[${new Date().toISOString()}] ${msg}\n`;
    fs_1.default.appendFileSync(TMP_LOG, entry);
    console.error(entry.trim());
}
const ScanFileArgsSchema = zod_1.z.object({
    file: zod_1.z.string().describe("Path to the APK or IPA file to scan with MobSF")
});
function scanFile(_a) {
    return __awaiter(this, arguments, void 0, function* ({ file }) {
        var _b;
        const ext = path_1.default.extname(file).toLowerCase();
        const scanType = ext === ".apk" ? "apk" : ext === ".ipa" ? "ios" : null;
        if (!scanType) {
            return {
                isError: true,
                content: [{ type: "text", text: "Unsupported file type. Must be .apk or .ipa" }]
            };
        }
        try {
            log(`Uploading file: ${file}`);
            const form = new form_data_1.default();
            form.append("file", fs_1.default.createReadStream(file));
            const uploadRes = yield axios_1.default.post(`${MOBSF_URL}/api/v1/upload`, form, {
                headers: Object.assign({ Authorization: MOBSF_API_KEY }, form.getHeaders())
            });
            const { hash, file_name } = uploadRes.data;
            log(`Uploaded successfully. Hash: ${hash}, File: ${file_name}`);
            const scanForm = new url_1.URLSearchParams();
            scanForm.append("hash", hash);
            scanForm.append("scan_type", scanType);
            scanForm.append("file_name", file_name);
            yield axios_1.default.post(`${MOBSF_URL}/api/v1/scan`, scanForm.toString(), {
                headers: {
                    Authorization: MOBSF_API_KEY,
                    "Content-Type": "application/x-www-form-urlencoded"
                }
            });
            const reportForm = new url_1.URLSearchParams();
            reportForm.append("hash", hash);
            const reportRes = yield axios_1.default.post(`${MOBSF_URL}/api/v1/report_json`, reportForm.toString(), {
                headers: {
                    Authorization: MOBSF_API_KEY,
                    "Content-Type": "application/x-www-form-urlencoded"
                }
            });
            const report = reportRes.data;
            const summary = scanType === "apk"
                ? {
                    app_name: report.app_name,
                    package_name: report.package_name,
                    version_name: report.version_name,
                    permissions: report.permissions,
                    exported_activities: report.exported_activities,
                    main_activity: report.main_activity,
                    activities: report.activities,
                    services: report.services,
                    receivers: report.receivers,
                    providers: report.providers,
                    libraries: report.libraries,
                    certificate_analysis: {
                        certificate_summary: report.certificate_summary
                    },
                    manifest_analysis: {
                        manifest_findings: report.manifest_findings
                    },
                    android_api: report.android_api,
                    code_analysis: report.code_analysis,
                    urls: report.urls,
                    domains: report.domains,
                    firebase_urls: report.firebase_urls,
                    analysis_findings: {
                        manifest_analysis: report.manifest_analysis,
                        urls: report.urls,
                        domains: report.domains,
                        tracker_analysis: report.tracker_analysis,
                        network_security: report.network_security
                    }
                }
                : {
                    app_name: report.app_name,
                    bundle_id: report.identifier,
                    version: report.version,
                    min_ios_version: report.minimum_os,
                    platform: report.platform,
                    binary_archs: report.archs,
                    entitlements: report.entitlements,
                    url_schemes: report.url_schemes,
                    analysis_findings: {
                        binary_code_analysis: report.binary_code_analysis,
                        //urls:report.urls,
                        possible_hardcoded_secrets: report.possible_hardcoded_secrets,
                        binary_analysis: report.binary_analysis,
                        strings_analysis: report.strings_analysis,
                        keychain_analysis: report.keychain_analysis
                    }
                };
            return {
                content: [{ type: "text", text: JSON.stringify(summary, null, 2) }]
            };
        }
        catch (error) {
            const msg = ((_b = error.response) === null || _b === void 0 ? void 0 : _b.data) ? JSON.stringify(error.response.data) : error.message || error.toString();
            log(`MobSF error: ${msg}`);
            return {
                isError: true,
                content: [{ type: "text", text: `MobSF scan failed: ${msg}` }]
            };
        }
    });
}
const server = new index_js_1.Server({ name: "mobsf", version: "1.0.0" }, { capabilities: { tools: { listChanged: true } } });
server.setRequestHandler(types_js_1.InitializeRequestSchema, () => __awaiter(void 0, void 0, void 0, function* () {
    log("Received initialize request");
    return {
        protocolVersion: "2024-11-05",
        capabilities: { tools: { listChanged: true } },
        serverInfo: { name: "mobsf", version: "1.0.0" },
        instructions: "This tool allows MobSF scanning (APK/IPA) via Claude using MCP."
    };
}));
server.setRequestHandler(types_js_1.ListToolsRequestSchema, () => __awaiter(void 0, void 0, void 0, function* () {
    return {
        tools: [
            {
                name: "scanFile",
                description: "Upload and scan an APK or IPA using MobSF",
                inputSchema: (0, zod_to_json_schema_1.zodToJsonSchema)(ScanFileArgsSchema)
            }
        ]
    };
}));
server.setRequestHandler(types_js_1.CallToolRequestSchema, (req) => __awaiter(void 0, void 0, void 0, function* () {
    const { name, arguments: args } = req.params;
    log(`Tool call received: ${name}`);
    if (name === "scanFile") {
        const parsed = ScanFileArgsSchema.safeParse(args);
        if (!parsed.success) {
            return {
                isError: true,
                content: [{ type: "text", text: "Invalid input to scanFile" }]
            };
        }
        return yield scanFile(parsed.data);
    }
    return {
        isError: true,
        content: [{ type: "text", text: `Unknown tool: ${name}` }]
    };
}));
function run() {
    return __awaiter(this, void 0, void 0, function* () {
        log("Starting MobSF MCP server...");
        try {
            const transport = new stdio_js_1.StdioServerTransport();
            yield server.connect(transport);
            log("Server connected and ready.");
        }
        catch (err) {
            log(`Fatal startup error: ${err.message}`);
            process.exit(1);
        }
    });
}
run();
