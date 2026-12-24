// ============================================================================
// AI Provider Wire Adapters (Anthropic, OpenAI Responses, Gemini, OpenAI Chat)
// ============================================================================
// Uniform wire-protocol adapter interface consumed by ./agent_step_loop.js.
// Handles multimodal attachments, reasoning effort parameters, and tool-result
// frames for all 4 supported API formats.

import { isOpenRouterTarget, isDeepSeekTarget } from "./provider_catalog.js";
import {
  LLM_REQUEST_TIMEOUT_MS,
  createAbortError,
  throwIfAborted,
  parseToolArgs,
  extractMessageText,
  sanitizeGeminiSchema,
  redactSecrets,
  readJsonResponse,
  fetchJsonWithTimeout,
  supportsGeminiMultimodalFunctionResponse,
} from "./wire_http.js";

export {
  LLM_REQUEST_TIMEOUT_MS,
  createAbortError,
  throwIfAborted,
  parseToolArgs,
  extractMessageText,
  sanitizeGeminiSchema,
  redactSecrets,
  readJsonResponse,
  fetchJsonWithTimeout,
};

// ---------------------------------------------------------------------------
// 1. Anthropic Messages API (anthropic_messages)
// ---------------------------------------------------------------------------

const anthropicMessagesAdapter = Object.freeze({
  format: "anthropic_messages",

  createSession({ promptText, images }) {
    const userContent = [];
    for (const img of images) {
      userContent.push({
        type: "image",
        source: {
          type: "base64",
          media_type: img.mediaType,
          data: img.base64,
        },
      });
    }
    userContent.push({ type: "text", text: promptText });
    return { messages: [{ role: "user", content: userContent }] };
  },

  callModel({ session, url, apiKey, model, systemPrompt, tools, reasoningEffort = "default", signal, fetchImpl }) {
    const anthropicTools = tools.map((t) => ({
      name: t.name,
      description: t.description || "",
      input_schema: t.inputSchema || { type: "object", properties: {} },
    }));
    const headers = {
      "Content-Type": "application/json",
      "anthropic-version": "2023-06-01",
      "anthropic-dangerous-direct-browser-access": "true",
    };
    if (apiKey) headers["x-api-key"] = apiKey;

    const hasEffort = Boolean(reasoningEffort && reasoningEffort !== "default");
    const isDeepEffort = reasoningEffort === "xhigh" || reasoningEffort === "max";
    const payload = {
      model,
      max_tokens: isDeepEffort ? 32768 : hasEffort ? 16384 : 8192,
      system: systemPrompt,
      messages: session.messages,
    };
    if (reasoningEffort === "between_tools") {
      payload.thinking = { type: "between_tools" };
    } else if (hasEffort) {
      payload.thinking = { type: "adaptive" };
      payload.output_config = { effort: reasoningEffort };
    }
    if (anthropicTools.length > 0) payload.tools = anthropicTools;

    return fetchJsonWithTimeout({
      url,
      init: {
        method: "POST",
        headers,
        credentials: "omit",
        redirect: "error",
        body: JSON.stringify(payload),
      },
      label: "Anthropic",
      apiKey,
      signal,
      fetchImpl,
    });
  },

  parseResponse({ session, data }) {
    const contentBlocks = Array.isArray(data?.content) ? data.content : [];
    session.messages.push({ role: "assistant", content: contentBlocks });

    const text = contentBlocks
      .filter((b) => b?.type === "text" && typeof b.text === "string")
      .map((b) => b.text)
      .join("\n");
    const toolCalls = contentBlocks
      .filter((b) => b?.type === "tool_use")
      .map((tu) => ({ id: tu.id, name: tu.name, args: parseToolArgs(tu.input) }));
    return { text, toolCalls };
  },

  appendToolResults({ session, toolResults }) {
    const blocks = toolResults.map((tr) => {
      if (!tr.ok) {
        return {
          type: "tool_result",
          tool_use_id: tr.call.id,
          content: `Error (${tr.errorMessage})`,
          is_error: true,
        };
      }
      const content = tr.visionImage
        ? [
            { type: "text", text: tr.text },
            {
              type: "image",
              source: {
                type: "base64",
                media_type: tr.visionImage.mimeType,
                data: tr.visionImage.base64,
              },
            },
          ]
        : tr.text;
      return { type: "tool_result", tool_use_id: tr.call.id, content };
    });
    session.messages.push({ role: "user", content: blocks });
  },
});

// ---------------------------------------------------------------------------
// 2. OpenAI Responses API (openai_responses)
//    Stateless full input history works across OpenAI and third-party relays.
// ---------------------------------------------------------------------------

const openaiResponsesAdapter = Object.freeze({
  format: "openai_responses",

  createSession({ promptText, images }) {
    const userContent = [{ type: "input_text", text: promptText }];
    for (const img of images) {
      userContent.push({ type: "input_image", image_url: img.dataUrl });
    }
    return { input: [{ role: "user", content: userContent }] };
  },

  callModel({ session, url, apiKey, model, systemPrompt, tools, reasoningEffort = "default", signal, fetchImpl }) {
    const respTools = tools.map((t) => ({
      type: "function",
      name: t.name,
      description: t.description || "",
      parameters: t.inputSchema || { type: "object", properties: {} },
      strict: false,
    }));
    const headers = { "Content-Type": "application/json" };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

    const payload = {
      model,
      instructions: systemPrompt,
      input: session.input,
    };
    if (reasoningEffort && reasoningEffort !== "default") {
      payload.reasoning = { effort: reasoningEffort };
    }
    if (respTools.length > 0) payload.tools = respTools;

    return fetchJsonWithTimeout({
      url,
      init: {
        method: "POST",
        headers,
        credentials: "omit",
        redirect: "error",
        body: JSON.stringify(payload),
      },
      label: "OpenAI Responses",
      apiKey,
      signal,
      fetchImpl,
    });
  },

  parseResponse({ session, data, step }) {
    const outputItems = Array.isArray(data?.output) ? data.output : [];
    const textChunks = [];
    const toolCalls = [];
    let fcIdx = 0;

    for (const item of outputItems) {
      if (!item || typeof item !== "object") continue;
      if (item.type === "reasoning") {
        session.input.push({
          type: "reasoning",
          ...(item.id ? { id: item.id } : {}),
          summary: Array.isArray(item.summary) ? item.summary : [],
          ...(item.encrypted_content ? { encrypted_content: item.encrypted_content } : {}),
        });
      } else if (item.type === "message") {
        const normalizedParts = [];
        if (Array.isArray(item.content)) {
          for (const part of item.content) {
            if (typeof part?.text === "string" && part.text) {
              textChunks.push(part.text);
              normalizedParts.push({ type: "output_text", text: part.text });
            }
          }
        } else if (typeof item.content === "string" && item.content) {
          textChunks.push(item.content);
          normalizedParts.push({ type: "output_text", text: item.content });
        }
        if (normalizedParts.length > 0) {
          session.input.push({ role: "assistant", content: normalizedParts });
        }
      } else if (item.type === "function_call") {
        const callId = item.call_id || item.id || `call_${step}_${fcIdx++}`;
        const argsStr =
          typeof item.arguments === "string"
            ? item.arguments
            : JSON.stringify(item.arguments ?? {});
        session.input.push({
          type: "function_call",
          call_id: callId,
          name: item.name,
          arguments: argsStr,
        });
        toolCalls.push({ id: callId, name: item.name, args: parseToolArgs(item.arguments) });
      }
    }

    if (textChunks.length === 0 && typeof data?.output_text === "string" && data.output_text) {
      textChunks.push(data.output_text);
      session.input.push({
        role: "assistant",
        content: [{ type: "output_text", text: data.output_text }],
      });
    }

    return { text: textChunks.join("\n"), toolCalls };
  },

  appendToolResults({ session, toolResults }) {
    const turnVisionImages = [];
    for (const tr of toolResults) {
      session.input.push({
        type: "function_call_output",
        call_id: tr.call.id,
        output: tr.ok ? tr.text : `Error (${tr.errorMessage})`,
      });
      if (tr.ok && tr.visionImage) {
        turnVisionImages.push(tr.visionImage);
      }
    }
    if (turnVisionImages.length > 0) {
      session.input.push({
        role: "user",
        content: [
          {
            type: "input_text",
            text:
              turnVisionImages.length === 1
                ? "Attached screenshot from cdp_screenshot."
                : `Attached ${turnVisionImages.length} screenshots from cdp_screenshot.`,
          },
          ...turnVisionImages.map((img) => ({
            type: "input_image",
            image_url: img.dataUrl,
          })),
        ],
      });
    }
  },
});

// ---------------------------------------------------------------------------
// 3. Google Gemini generateContent API (gemini)
// ---------------------------------------------------------------------------

const geminiAdapter = Object.freeze({
  format: "gemini",

  createSession({ promptText, images, model, endpointUrl }) {
    const useInlineFnParts =
      supportsGeminiMultimodalFunctionResponse(model) ||
      supportsGeminiMultimodalFunctionResponse(endpointUrl);
    const userParts = [{ text: promptText }];
    for (const img of images) {
      userParts.push({
        inlineData: { mimeType: img.mediaType, data: img.base64 },
      });
    }
    return {
      contents: [{ role: "user", parts: userParts }],
      useInlineFnParts,
    };
  },

  callModel({ session, url, apiKey, model = "", systemPrompt, tools, reasoningEffort = "default", signal, fetchImpl }) {
    const declarations = tools.map((t) => {
      const decl = { name: t.name, description: t.description || "" };
      const params = sanitizeGeminiSchema(t.inputSchema);
      if (params) decl.parameters = params;
      return decl;
    });

    const headers = { "Content-Type": "application/json" };
    if (apiKey) headers["x-goog-api-key"] = apiKey;

    const payload = {
      systemInstruction: { parts: [{ text: systemPrompt }] },
      contents: session.contents,
    };
    if (reasoningEffort && reasoningEffort !== "default") {
      const legacy25Re = /(?:^|[/:])gemini-2\.5(?:[.-]|[:/?]|$)/i;
      if (legacy25Re.test(String(model || "")) || legacy25Re.test(String(url || ""))) {
        const budgets = { minimal: 0, low: 2048, medium: 8192, high: 24576, xhigh: 32768 };
        payload.generationConfig = {
          thinkingConfig: { thinkingBudget: budgets[reasoningEffort] ?? 8192 },
        };
      } else {
        payload.generationConfig = {
          thinkingConfig: { thinkingLevel: reasoningEffort.toUpperCase() },
        };
      }
    }
    if (declarations.length > 0) {
      payload.tools = [{ functionDeclarations: declarations }];
    }

    return fetchJsonWithTimeout({
      url,
      init: {
        method: "POST",
        headers,
        credentials: "omit",
        redirect: "error",
        body: JSON.stringify(payload),
      },
      label: "Gemini",
      apiKey,
      signal,
      fetchImpl,
    });
  },

  parseResponse({ session, data }) {
    const candidate = data?.candidates?.[0];
    const modelContent = candidate?.content;
    if (!modelContent) {
      if (data?.promptFeedback?.blockReason) {
        throw new Error(`Gemini blocked prompt (${data.promptFeedback.blockReason})`);
      }
      throw new Error("Empty response from Gemini API");
    }

    const parts = Array.isArray(modelContent.parts) ? modelContent.parts : [];
    // Preserve exact model parts (including thoughtSignature if present)
    session.contents.push({ role: modelContent.role || "model", parts });

    const text = parts
      .filter((p) => typeof p?.text === "string" && !p.thought)
      .map((p) => p.text)
      .join("\n");
    const toolCalls = parts
      .filter((p) => p && p.functionCall)
      .map((p) => ({
        id: p.functionCall.id || null,
        name: p.functionCall.name,
        args: parseToolArgs(p.functionCall.args),
      }));
    return { text, toolCalls };
  },

  appendToolResults({ session, toolResults }) {
    const responseParts = [];
    const turnVisionImages = [];
    for (const tr of toolResults) {
      const fr = { name: tr.call.name, response: {} };
      if (tr.call.id) fr.id = tr.call.id;
      if (tr.ok) {
        fr.response = { result: tr.text };
        if (tr.visionImage) {
          if (session.useInlineFnParts) {
            fr.parts = [
              {
                inlineData: {
                  mimeType: tr.visionImage.mimeType || "image/png",
                  data: tr.visionImage.base64,
                },
              },
            ];
          } else {
            turnVisionImages.push(tr.visionImage);
          }
        }
      } else {
        fr.response = { error: tr.errorMessage };
      }
      responseParts.push({ functionResponse: fr });
    }
    session.contents.push({ role: "user", parts: responseParts });
    if (turnVisionImages.length > 0) {
      session.contents.push({
        role: "user",
        parts: [
          {
            text:
              turnVisionImages.length === 1
                ? "Attached screenshot from cdp_screenshot."
                : `Attached ${turnVisionImages.length} screenshots from cdp_screenshot.`,
          },
          ...turnVisionImages.map((img) => ({
            inlineData: {
              mimeType: img.mimeType || "image/png",
              data: img.base64,
            },
          })),
        ],
      });
    }
  },
});

// ---------------------------------------------------------------------------
// 4. OpenAI Chat Completions API (openai_chat)
// ---------------------------------------------------------------------------

const openaiChatAdapter = Object.freeze({
  format: "openai_chat",

  createSession({ promptText, images }) {
    const userContent =
      images.length > 0
        ? [
            { type: "text", text: promptText },
            ...images.map((img) => ({
              type: "image_url",
              image_url: { url: img.dataUrl },
            })),
          ]
        : promptText;
    return { messages: [{ role: "user", content: userContent }] };
  },

  callModel({ session, url, apiKey, model, provider = "openai", systemPrompt, tools, reasoningEffort = "default", signal, fetchImpl }) {
    const oaTools = tools.map((t) => ({
      type: "function",
      function: {
        name: t.name,
        description: t.description || "",
        parameters: t.inputSchema || { type: "object", properties: {} },
      },
    }));
    const headers = { "Content-Type": "application/json" };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

    const payload = {
      model,
      messages: [{ role: "system", content: systemPrompt }, ...session.messages],
    };
    if (reasoningEffort && reasoningEffort !== "default") {
      if (isOpenRouterTarget(provider, url)) {
        payload.reasoning = { effort: reasoningEffort };
      } else if (isDeepSeekTarget(provider, url)) {
        if (reasoningEffort === "none") {
          payload.thinking = { type: "disabled" };
        } else {
          payload.thinking = { type: "enabled" };
          payload.reasoning_effort = reasoningEffort;
        }
      } else {
        payload.reasoning_effort = reasoningEffort;
      }
    }
    if (oaTools.length > 0) payload.tools = oaTools;

    return fetchJsonWithTimeout({
      url,
      init: {
        method: "POST",
        headers,
        credentials: "omit",
        redirect: "error",
        body: JSON.stringify(payload),
      },
      label: "OpenAI Chat",
      apiKey,
      signal,
      fetchImpl,
    });
  },

  parseResponse({ session, data }) {
    const msg = data?.choices?.[0]?.message;
    if (!msg) throw new Error("Empty response from LLM");

    const assistantMsg = {
      role: msg.role || "assistant",
      content: msg.content ?? null,
    };
    if (typeof msg.reasoning_content === "string") {
      assistantMsg.reasoning_content = msg.reasoning_content;
    }
    if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
      assistantMsg.tool_calls = msg.tool_calls;
    }
    session.messages.push(assistantMsg);

    const text = extractMessageText(msg.content);
    const rawCalls = Array.isArray(msg.tool_calls) ? msg.tool_calls : [];
    const toolCalls = rawCalls.map((tc) => ({
      id: tc.id,
      name: tc?.function?.name,
      args: parseToolArgs(tc?.function?.arguments),
    }));
    return { text, toolCalls };
  },

  appendToolResults({ session, toolResults }) {
    const turnVisionImages = [];
    for (const tr of toolResults) {
      session.messages.push({
        role: "tool",
        tool_call_id: tr.call.id,
        content: tr.ok ? tr.text : `Error (${tr.errorMessage})`,
      });
      if (tr.ok && tr.visionImage) {
        turnVisionImages.push(tr.visionImage);
      }
    }
    if (turnVisionImages.length > 0) {
      session.messages.push({
        role: "user",
        content: [
          {
            type: "text",
            text:
              turnVisionImages.length === 1
                ? "Attached screenshot from cdp_screenshot."
                : `Attached ${turnVisionImages.length} screenshots from cdp_screenshot.`,
          },
          ...turnVisionImages.map((img) => ({
            type: "image_url",
            image_url: { url: img.dataUrl },
          })),
        ],
      });
    }
  },
});

export const WIRE_ADAPTERS = Object.freeze({
  anthropic_messages: anthropicMessagesAdapter,
  openai_responses: openaiResponsesAdapter,
  gemini: geminiAdapter,
  openai_chat: openaiChatAdapter,
});

export function getWireAdapter(apiFormat) {
  const key = typeof apiFormat === "string" ? apiFormat.trim() : "";
  if (!Object.hasOwn(WIRE_ADAPTERS, key)) {
    throw new Error(`Unsupported apiFormat "${apiFormat}".`);
  }
  return WIRE_ADAPTERS[key];
}
