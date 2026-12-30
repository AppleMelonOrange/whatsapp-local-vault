// SPDX-License-Identifier: LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
//
// Stateless JSONL adapter for Apple local on-device AI (Vision, SpeechAnalyzer, FoundationModels).
// Never downloads models or makes network calls; gates Speech strictly on installedLocales.

import AVFAudio
import CoreGraphics
import Foundation
import FoundationModels
import ImageIO
import Speech
import Vision

func nowMs() -> Double {
    Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000.0
}

func emitLine(_ obj: [String: Any]) {
    guard JSONSerialization.isValidJSONObject(obj),
          let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
          let str = String(data: data, encoding: .utf8) else {
        let fallback = "{\"error\":\"json_serialization_failed\"}\n"
        fputs(fallback, stdout)
        fflush(stdout)
        return
    }
    fputs(str + "\n", stdout)
    fflush(stdout)
}

@available(macOS 26.0, *)
func handleVision(sha: String, path: String, tasks: Set<String>, engineId: String) async {
    let url = URL(fileURLWithPath: path)
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
          let cgImage = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
        for task in tasks where task == "ocr" || task == "labels" {
            emitLine(["sha256": sha, "task": task, "engine": engineId, "error": "Failed to load CGImage"])
        }
        return
    }

    let handler = ImageRequestHandler(cgImage)

    if tasks.contains("ocr") {
        let t0 = nowMs()
        do {
            var req = RecognizeTextRequest()
            req.recognitionLevel = .accurate
            req.automaticallyDetectsLanguage = true
            req.recognitionLanguages = [
                Locale.Language(identifier: "zh-Hant"),
                Locale.Language(identifier: "zh-Hans"),
                Locale.Language(identifier: "en-US"),
            ]
            req.usesLanguageCorrection = true
            let obs = try await handler.perform(req)
            let lines = obs.compactMap { $0.topCandidates(1).first?.string }
            let ocrText = lines.joined(separator: "\n")

            var tablesCount = 0
            var barcodes: [String] = []
            var docTranscript = ""
            if !ocrText.isEmpty {
                do {
                    var docReq = RecognizeDocumentsRequest()
                    docReq.textRecognitionOptions.automaticallyDetectLanguage = true
                    docReq.textRecognitionOptions.recognitionLanguages = req.recognitionLanguages
                    if let doc = try await handler.perform(docReq).first {
                        docTranscript = doc.document.text.transcript
                        tablesCount = doc.document.tables.count
                        barcodes = doc.document.barcodes.compactMap { $0.payloadString }
                    }
                } catch {
                    // Keep primary RecognizeTextRequest output if document structure pass fails.
                }
            }

            let finalText = ocrText.isEmpty ? docTranscript : ocrText
            emitLine([
                "sha256": sha,
                "task": "ocr",
                "engine": engineId,
                "lang": "auto",
                "text": finalText,
                "data_json": [
                    "line_count": lines.count,
                    "tables_count": tablesCount,
                    "barcodes": barcodes,
                    "width": cgImage.width,
                    "height": cgImage.height,
                ],
                "elapsed_ms": Int((nowMs() - t0).rounded()),
            ])
        } catch {
            emitLine(["sha256": sha, "task": "ocr", "engine": engineId, "error": "\(error)"])
        }
    }

    if tasks.contains("labels") {
        let t0 = nowMs()
        do {
            let clsReq = ClassifyImageRequest()
            let obs = try await handler.perform(clsReq)
            let top = obs
                .filter { $0.confidence >= 0.15 }
                .sorted { $0.confidence > $1.confidence }
                .prefix(8)
            let labelNames = top.map { $0.identifier }
            let labelObjects: [[String: Any]] = top.map {
                ["label": $0.identifier, "confidence": Double(String(format: "%.3f", $0.confidence)) ?? 0.0]
            }
            emitLine([
                "sha256": sha,
                "task": "labels",
                "engine": engineId,
                "lang": "en",
                "text": labelNames.joined(separator: ", "),
                "data_json": ["labels": labelObjects],
                "elapsed_ms": Int((nowMs() - t0).rounded()),
            ])
        } catch {
            emitLine(["sha256": sha, "task": "labels", "engine": engineId, "error": "\(error)"])
        }
    }
}

@available(macOS 26.0, *)
func handleTranscript(sha: String, path: String, engineId: String) async {
    let t0 = nowMs()
    let parts = engineId.split(separator: ":", maxSplits: 1).map(String.init)
    let kind = parts[0]
    let localeId = parts.count > 1 ? parts[1] : "zh_HK"
    let targetLocale = Locale(identifier: localeId)

    let url = URL(fileURLWithPath: path)
    let audioFile: AVAudioFile
    do {
        // AVAudioFile decodes WhatsApp .opus natively on macOS 26+.
        audioFile = try AVAudioFile(forReading: url)
    } catch {
        emitLine(["sha256": sha, "task": "transcript", "engine": engineId, "error": "AVAudioFile open failed: \(error)"])
        return
    }

    do {
        if kind == "apple-dictation" {
            // Gate strictly on installedLocales: AssetInventory.status reports .supported even when installed.
            let installed = await DictationTranscriber.installedLocales
            guard let matched = installed.first(where: { $0.identifier == localeId }) else {
                emitLine(["sha256": sha, "task": "transcript", "engine": engineId, "error": "Locale \(localeId) not installed for DictationTranscriber"])
                return
            }
            let transcriber = DictationTranscriber(locale: matched, preset: .longDictation)
            let analyzer = SpeechAnalyzer(modules: [transcriber])
            let collector = Task<String, Error> {
                var chunks: [String] = []
                for try await res in transcriber.results {
                    let s = String(res.text.characters).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !s.isEmpty { chunks.append(s) }
                }
                return chunks.joined(separator: " ")
            }
            _ = try await analyzer.analyzeSequence(from: audioFile)
            try await analyzer.finalizeAndFinishThroughEndOfInput()
            let text = try await collector.value
            emitLine([
                "sha256": sha,
                "task": "transcript",
                "engine": engineId,
                "lang": matched.identifier,
                "text": text,
                "elapsed_ms": Int((nowMs() - t0).rounded()),
            ])
        } else if kind == "apple-speech" {
            let installed = await SpeechTranscriber.installedLocales
            guard let matched = installed.first(where: { $0.identifier == localeId }) else {
                emitLine(["sha256": sha, "task": "transcript", "engine": engineId, "error": "Locale \(localeId) not installed for SpeechTranscriber"])
                return
            }
            let transcriber = SpeechTranscriber(locale: matched, preset: .transcription)
            let analyzer = SpeechAnalyzer(modules: [transcriber])
            let collector = Task<String, Error> {
                var chunks: [String] = []
                for try await res in transcriber.results {
                    let s = String(res.text.characters).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !s.isEmpty { chunks.append(s) }
                }
                return chunks.joined(separator: " ")
            }
            _ = try await analyzer.analyzeSequence(from: audioFile)
            try await analyzer.finalizeAndFinishThroughEndOfInput()
            let text = try await collector.value
            emitLine([
                "sha256": sha,
                "task": "transcript",
                "engine": engineId,
                "lang": matched.identifier,
                "text": text,
                "elapsed_ms": Int((nowMs() - t0).rounded()),
            ])
        } else {
            emitLine(["sha256": sha, "task": "transcript", "engine": engineId, "error": "Unknown Apple STT engine kind: \(kind) (locale \(targetLocale.identifier))"])
        }
    } catch {
        emitLine(["sha256": sha, "task": "transcript", "engine": engineId, "error": "\(error)"])
    }
}

@available(macOS 26.0, *)
func fmOptionalString(_ dict: [String: Any], _ key: String) -> Any {
    guard let val = dict[key] as? String else { return NSNull() }
    let trimmed = val.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? NSNull() : trimmed
}

@available(macOS 26.0, *)
func fmOptionalNumber(_ dict: [String: Any], _ key: String) -> Any {
    if let n = dict[key] as? NSNumber {
        return n.doubleValue
    }
    if let d = dict[key] as? Double {
        return d
    }
    return NSNull()
}

@available(macOS 26.0, *)
func fmMapRefs(_ raw: Any?, refMap: [String: String]) -> [String] {
    guard let arr = raw as? [String] else { return [] }
    var seen = Set<String>()
    var out: [String] = []
    for tag in arr {
        let key = tag.trimmingCharacters(in: .whitespacesAndNewlines)
        if let sid = refMap[key], !seen.contains(sid) {
            seen.insert(sid)
            out.append(sid)
        }
    }
    return out
}

@available(macOS 26.0, *)
func buildThreadSchema(task: String) throws -> GenerationSchema {
    let strSchema = DynamicGenerationSchema(type: String.self)
    let strArrSchema = DynamicGenerationSchema(arrayOf: strSchema)
    switch task {
    case "minutes":
        let itemSchema = DynamicGenerationSchema(
            name: "MinutesItem",
            properties: [
                DynamicGenerationSchema.Property(
                    name: "text",
                    description: "Concise bullet statement grounded in the transcript.",
                    schema: strSchema
                ),
                DynamicGenerationSchema.Property(
                    name: "refs",
                    description: "Exact message tags like M1, M2 supporting this item.",
                    schema: strArrSchema
                ),
            ]
        )
        let itemArr = DynamicGenerationSchema(arrayOf: DynamicGenerationSchema(referenceTo: "MinutesItem"))
        let root = DynamicGenerationSchema(
            name: "MinutesOutput",
            properties: [
                DynamicGenerationSchema.Property(name: "title", description: "Short window title.", schema: strSchema),
                DynamicGenerationSchema.Property(name: "summary", description: "Brief narrative summary.", schema: strSchema),
                DynamicGenerationSchema.Property(name: "key_points", description: "Main topics discussed.", schema: itemArr),
                DynamicGenerationSchema.Property(name: "decisions", description: "Concrete decisions reached.", schema: itemArr),
                DynamicGenerationSchema.Property(name: "open_questions", description: "Unresolved questions or follow-ups.", schema: itemArr),
            ]
        )
        return try GenerationSchema(root: root, dependencies: [itemSchema])

    case "actions":
        let kindSchema = DynamicGenerationSchema(
            name: "ActionKind",
            anyOf: ["task", "reminder", "event"]
        )
        let actionSchema = DynamicGenerationSchema(
            name: "ActionItem",
            properties: [
                DynamicGenerationSchema.Property(name: "kind", schema: kindSchema),
                DynamicGenerationSchema.Property(name: "title", description: "Clear actionable title.", schema: strSchema),
                DynamicGenerationSchema.Property(name: "due_or_start", description: "Date/time phrase if stated.", schema: strSchema, isOptional: true),
                DynamicGenerationSchema.Property(name: "owner", description: "Person responsible if stated.", schema: strSchema, isOptional: true),
                DynamicGenerationSchema.Property(name: "location", description: "Place or venue if stated.", schema: strSchema, isOptional: true),
                DynamicGenerationSchema.Property(name: "notes", description: "Short extra detail if stated.", schema: strSchema, isOptional: true),
                DynamicGenerationSchema.Property(name: "ref", description: "Exact source message tag like M1.", schema: strSchema),
            ]
        )
        let root = DynamicGenerationSchema(
            name: "ActionsOutput",
            properties: [
                DynamicGenerationSchema.Property(
                    name: "items",
                    description: "Concrete tasks, reminders, or events; empty array if none.",
                    schema: DynamicGenerationSchema(arrayOf: actionSchema)
                ),
            ]
        )
        return try GenerationSchema(root: root, dependencies: [])

    case "receipt":
        let catSchema = DynamicGenerationSchema(
            name: "ReceiptCategory",
            anyOf: ["food", "transport", "shopping", "bills", "tech", "travel", "other"]
        )
        let receiptSchema = DynamicGenerationSchema(
            name: "ReceiptItem",
            properties: [
                DynamicGenerationSchema.Property(name: "merchant", description: "Merchant or vendor name.", schema: strSchema),
                DynamicGenerationSchema.Property(name: "date", description: "Receipt date if shown.", schema: strSchema, isOptional: true),
                DynamicGenerationSchema.Property(name: "currency", description: "Currency code or symbol like HKD, USD, HK$.", schema: strSchema, isOptional: true),
                DynamicGenerationSchema.Property(name: "total", description: "Total amount paid as a number if shown.", schema: DynamicGenerationSchema(type: Double.self), isOptional: true),
                DynamicGenerationSchema.Property(name: "category", schema: catSchema),
                DynamicGenerationSchema.Property(name: "summary", description: "Brief description of items/payment.", schema: strSchema),
                DynamicGenerationSchema.Property(name: "ref", description: "Exact source message tag like M1.", schema: strSchema),
            ]
        )
        let root = DynamicGenerationSchema(
            name: "ReceiptOutput",
            properties: [
                DynamicGenerationSchema.Property(
                    name: "receipts",
                    description: "Only actual purchase receipts, invoices, or payment confirmations; empty array if none.",
                    schema: DynamicGenerationSchema(arrayOf: receiptSchema)
                ),
            ]
        )
        return try GenerationSchema(root: root, dependencies: [])

    default:
        throw NSError(domain: "AppleEnrich", code: 1, userInfo: [NSLocalizedDescriptionKey: "Unsupported thread task: \(task)"])
    }
}

@available(macOS 26.0, *)
func buildThreadInstructions(task: String, langHint: String) -> String {
    let langRule = (langHint.isEmpty || langHint == "auto")
        ? "Match the conversation language naturally (Hong Kong Traditional Chinese or English)."
        : "Respond in language: \(langHint)."
    let refRule = "Each message starts with a tag like [M1]. Cite ONLY exact tags present in the transcript (e.g. \"M1\"). Never invent tags or facts."
    switch task {
    case "minutes":
        return "You summarize a WhatsApp chat window into structured meeting-style minutes. \(langRule) \(refRule) A single chat (such as a family or general group) often contains multiple unrelated topics involving different people or sub-groups; do not blend them—separate distinct topics clearly (e.g. prefix points with [Topic] and note the people involved). Keep points concise and grounded strictly in the messages."
    case "actions":
        return "You extract concrete tasks, reminders, and scheduled events from a WhatsApp chat window. \(langRule) \(refRule) When a chat covers multiple topics, keep each item scoped to its own sub-topic and participants without merging unrelated threads. If no concrete task, reminder, or event exists, return items: []. Do not invent dates, owners, or locations."
    case "receipt":
        return "You extract real purchase receipts, invoices, and payment confirmations from a WhatsApp chat window (including attached Media OCR text). \(langRule) \(refRule) Strictly return receipts: [] if no real receipt, invoice, or payment confirmation exists. Never fabricate receipts from casual chatter."
    default:
        return "Extract structured data strictly grounded in the transcript. \(langRule) \(refRule)"
    }
}

@available(macOS 26.0, *)
func sanitizeThreadOutput(
    task: String,
    raw: [String: Any],
    refMap: [String: String]
) -> ([String: Any], String) {
    var searchParts: [String] = []
    switch task {
    case "minutes":
        let title = (raw["title"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let summary = (raw["summary"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !title.isEmpty { searchParts.append(title) }
        if !summary.isEmpty { searchParts.append(summary) }

        func mapSection(_ key: String) -> [[String: Any]] {
            let arr = raw[key] as? [[String: Any]] ?? []
            var out: [[String: Any]] = []
            for item in arr {
                let text = (item["text"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if text.isEmpty { continue }
                let sids = fmMapRefs(item["refs"], refMap: refMap)
                out.append(["text": text, "stanza_ids": sids])
                searchParts.append(text)
            }
            return out
        }

        let data: [String: Any] = [
            "title": title,
            "summary": summary,
            "key_points": mapSection("key_points"),
            "decisions": mapSection("decisions"),
            "open_questions": mapSection("open_questions"),
        ]
        return (data, searchParts.joined(separator: "\n"))

    case "actions":
        let allowedKinds: Set<String> = ["task", "reminder", "event"]
        let arr = raw["items"] as? [[String: Any]] ?? []
        var items: [[String: Any]] = []
        for item in arr {
            let refTag = (item["ref"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard let stanzaId = refMap[refTag] else { continue }
            let title = (item["title"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if title.isEmpty { continue }
            let rawKind = (item["kind"] as? String ?? "task").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let kind = allowedKinds.contains(rawKind) ? rawKind : "task"
            let due = fmOptionalString(item, "due_or_start")
            let owner = fmOptionalString(item, "owner")
            let location = fmOptionalString(item, "location")
            let notes = fmOptionalString(item, "notes")
            items.append([
                "kind": kind,
                "title": title,
                "due_or_start": due,
                "owner": owner,
                "location": location,
                "notes": notes,
                "stanza_id": stanzaId,
            ])
            var lineParts = [title]
            if let s = owner as? String { lineParts.append(s) }
            if let s = location as? String { lineParts.append(s) }
            if let s = due as? String { lineParts.append(s) }
            if let s = notes as? String { lineParts.append(s) }
            searchParts.append(lineParts.joined(separator: " "))
        }
        return (["items": items], searchParts.joined(separator: "\n"))

    case "receipt":
        let allowedCats: Set<String> = ["food", "transport", "shopping", "bills", "tech", "travel", "other"]
        let arr = raw["receipts"] as? [[String: Any]] ?? []
        var receipts: [[String: Any]] = []
        for item in arr {
            let refTag = (item["ref"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard let stanzaId = refMap[refTag] else { continue }
            let merchant = (item["merchant"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if merchant.isEmpty { continue }
            let rawCat = (item["category"] as? String ?? "other").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let category = allowedCats.contains(rawCat) ? rawCat : "other"
            let dateVal = fmOptionalString(item, "date")
            let currVal = fmOptionalString(item, "currency")
            let totalVal = fmOptionalNumber(item, "total")
            let summary = (item["summary"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            receipts.append([
                "merchant": merchant,
                "date": dateVal,
                "currency": currVal,
                "total": totalVal,
                "category": category,
                "summary": summary,
                "stanza_id": stanzaId,
            ])
            var lineParts = [merchant]
            if let s = dateVal as? String { lineParts.append(s) }
            if let s = currVal as? String { lineParts.append(s) }
            if let d = totalVal as? Double { lineParts.append(String(format: "%.2f", d)) }
            lineParts.append(category)
            if !summary.isEmpty { lineParts.append(summary) }
            searchParts.append(lineParts.joined(separator: " "))
        }
        return (["receipts": receipts], searchParts.joined(separator: "\n"))

    default:
        return ([:], "")
    }
}

let profileCategories: [String] = [
    "work_project",
    "family_household",
    "personal",
    "vendor_service",
    "finance_admin",
    "community_banter",
    "broadcast_info",
]
let profileRelevances: [String] = ["high", "medium", "low", "noise"]
let fastProfileMaxChars = 4500
let fastTopicsDirectoryMaxChars = 1500

func formatUserNotesBlock(_ raw: Any?) -> String {
    let text = (raw as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    guard !text.isEmpty else { return "" }
    return "\n\n=== HIGHEST-PRIORITY USER NOTES & CORRECTIONS ===\n\(text)"
}

func sanitizeEntities(_ raw: Any?, limit: Int = 12) -> [String] {
    guard let arr = raw as? [Any] else { return [] }
    var out: [String] = []
    var seen = Set<String>()
    for item in arr {
        let val = (item as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if val.isEmpty || val.count > 60 { continue }
        let key = val.lowercased()
        if seen.contains(key) { continue }
        seen.insert(key)
        out.append(val)
        if out.count >= limit { break }
    }
    return out
}

func sanitizeBool(_ raw: Any?) -> Bool {
    if let b = raw as? Bool { return b }
    if let n = raw as? NSNumber {
        if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue }
        return n.intValue != 0
    }
    return false
}

func clampConfidence(_ raw: Any?, defaultValue: Double = 0.7) -> Double {
    let val: Double
    if let n = raw as? NSNumber {
        if CFGetTypeID(n) == CFBooleanGetTypeID() { return defaultValue }
        val = n.doubleValue
    } else if let d = raw as? Double {
        val = d
    } else if let s = raw as? String, let d = Double(s.trimmingCharacters(in: .whitespacesAndNewlines)) {
        val = d
    } else {
        return defaultValue
    }
    guard val.isFinite else { return defaultValue }
    let clamped = max(0.0, min(1.0, val))
    return (clamped * 1000.0).rounded() / 1000.0
}

func compactProfileTranscriptTail(_ transcript: String, maxChars: Int) -> String {
    guard maxChars > 0 else { return "" }
    let cleaned = transcript.trimmingCharacters(in: .whitespacesAndNewlines)
    if cleaned.count <= maxChars { return cleaned }
    let lines = cleaned.components(separatedBy: .newlines)
    var kept: [String] = []
    var used = 0
    for line in lines.reversed() {
        let add = kept.isEmpty ? line.count : (line.count + 1)
        if used + add <= maxChars {
            kept.append(line)
            used += add
        } else {
            break
        }
    }
    if !kept.isEmpty {
        return kept.reversed().joined(separator: "\n")
    }
    guard let last = lines.last else { return "" }
    return String(last.suffix(maxChars))
}

@available(macOS 26.0, *)
func isNonFatalFMError(_ genErr: LanguageModelSession.GenerationError) -> Bool {
    switch genErr {
    case .exceededContextWindowSize, .guardrailViolation, .rateLimited:
        return true
    default:
        return false
    }
}

@available(macOS 26.0, *)
func emitFMGenerationError(base: [String: Any], genErr: LanguageModelSession.GenerationError) {
    var payload = base
    payload["error"] = fmGenerationErrorReason(genErr)
    if isNonFatalFMError(genErr) {
        payload["non_fatal"] = true
    }
    emitLine(payload)
}

@available(macOS 26.0, *)
func fmGenerationErrorReason(_ genErr: LanguageModelSession.GenerationError) -> String {
    switch genErr {
    case .exceededContextWindowSize(let ctx):
        return "exceededContextWindowSize: \(ctx.debugDescription)"
    case .assetsUnavailable(let ctx):
        return "assetsUnavailable: \(ctx.debugDescription)"
    case .guardrailViolation(let ctx):
        return "guardrailViolation: \(ctx.debugDescription)"
    case .unsupportedGuide(let ctx):
        return "unsupportedGuide: \(ctx.debugDescription)"
    case .unsupportedLanguageOrLocale(let ctx):
        return "unsupportedLanguageOrLocale: \(ctx.debugDescription)"
    case .decodingFailure(let ctx):
        return "decodingFailure: \(ctx.debugDescription)"
    case .rateLimited(let ctx):
        return "rateLimited: \(ctx.debugDescription)"
    case .concurrentRequests(let ctx):
        return "concurrentRequests: \(ctx.debugDescription)"
    case .refusal(_, let ctx):
        return "refusal: \(ctx.debugDescription)"
    @unknown default:
        return "generationError: \(genErr)"
    }
}

@available(macOS 26.0, *)
func extractBestEffortJSONObject(from rawText: String) -> [String: Any] {
    var cleaned = rawText.trimmingCharacters(in: .whitespacesAndNewlines)
    if cleaned.hasPrefix("```") {
        let lines = cleaned.components(separatedBy: .newlines)
        if lines.count >= 2 {
            let inner = lines.dropFirst().reversed().drop(while: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("```") }).reversed()
            cleaned = inner.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
        }
    }
    if let data = cleaned.data(using: .utf8),
       let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
        return obj
    }
    if let start = cleaned.firstIndex(of: "{"),
       let end = cleaned.lastIndex(of: "}"),
       start < end {
        let slice = String(cleaned[start...end])
        if let data = slice.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return obj
        }
    }
    return [:]
}

@available(macOS 26.0, *)
func handleContextualQA(req: [String: Any], engineId: String) async {
    let action = (req["action"] as? String ?? "ask").trimmingCharacters(in: .whitespacesAndNewlines)
    let systemPrompt = (req["system_prompt"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let userPrompt = (req["user_prompt"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

    guard !userPrompt.isEmpty else {
        emitLine([
            "task": "contextual_qa",
            "action": action,
            "engine": engineId,
            "error": "Missing user_prompt",
        ])
        return
    }

    let model = SystemLanguageModel.default
    guard case .available = model.availability else {
        emitLine([
            "task": "contextual_qa",
            "action": action,
            "engine": engineId,
            "error": "SystemLanguageModel unavailable: \(model.availability)",
        ])
        return
    }

    let t0 = nowMs()
    do {
        let session = systemPrompt.isEmpty
            ? LanguageModelSession()
            : LanguageModelSession(instructions: systemPrompt)
        let options = GenerationOptions(sampling: .greedy, maximumResponseTokens: 1200)
        let response = try await session.respond(to: userPrompt, options: options)
        let rawText = response.content.trimmingCharacters(in: .whitespacesAndNewlines)
        let dataJson = extractBestEffortJSONObject(from: rawText)
        emitLine([
            "task": "contextual_qa",
            "action": action,
            "engine": engineId,
            "text": rawText,
            "data_json": dataJson,
            "elapsed_ms": Int((nowMs() - t0).rounded()),
        ])
    } catch let genErr as LanguageModelSession.GenerationError {
        emitFMGenerationError(
            base: ["task": "contextual_qa", "action": action, "engine": engineId],
            genErr: genErr
        )
    } catch {
        emitLine([
            "task": "contextual_qa",
            "action": action,
            "engine": engineId,
            "error": "\(error)",
        ])
    }
}

@available(macOS 26.0, *)
func handleAppleProfileChat(req: [String: Any], engineId: String) async {
    let chatJid = (req["chat_jid"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let chatName = (req["chat_name"] as? String ?? chatJid).trimmingCharacters(in: .whitespacesAndNewlines)
    let chatType = (req["chat_type"] as? String ?? "dm").trimmingCharacters(in: .whitespacesAndNewlines)
    let tzLabel = (req["timezone"] as? String ?? "local").trimmingCharacters(in: .whitespacesAndNewlines)

    guard !chatJid.isEmpty else {
        emitLine(["chat_jid": chatJid, "task": "profile_chat", "engine": engineId, "error": "Missing chat_jid"])
        return
    }

    let model = SystemLanguageModel.default
    guard case .available = model.availability else {
        emitLine([
            "chat_jid": chatJid,
            "task": "profile_chat",
            "engine": engineId,
            "error": "SystemLanguageModel unavailable: \(model.availability)",
        ])
        return
    }

    var statsJson = "{}"
    if let stats = req["structural_stats"], JSONSerialization.isValidJSONObject(stats),
       let data = try? JSONSerialization.data(withJSONObject: stats, options: []),
       let s = String(data: data, encoding: .utf8) {
        statsJson = s
    }
    let memberNames = (req["member_names"] as? [Any] ?? [])
        .compactMap { ($0 as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }
    let placeholder = "(no text/media messages in sample)"
    let transcriptHeader = "\nTranscript (newest tail):\n"
    let fixedBase = [
        "Chat name: \(chatName)",
        "Chat type: \(chatType)",
        "Timezone: \(tzLabel)",
        "Structural stats: \(statsJson)",
    ].joined(separator: "\n")
    let membersLine = memberNames.isEmpty ? "" : "\nMembers (sample): \(memberNames.prefix(16).joined(separator: ", "))"
    let rawNotes = (req["user_notes"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let notesPrefix = "\n\n=== HIGHEST-PRIORITY USER NOTES & CORRECTIONS ===\n"
    // Reserve header + transcript header budget so prompt.count <= fastProfileMaxChars strictly by construction.
    let maxHeaderArea = max(0, fastProfileMaxChars - transcriptHeader.count)
    let clampedBase = fixedBase.count <= maxHeaderArea ? fixedBase : String(fixedBase.prefix(maxHeaderArea))
    var userNotesBlock = ""
    if !rawNotes.isEmpty {
        let notesBudget = max(0, maxHeaderArea - clampedBase.count - notesPrefix.count)
        if notesBudget > 0 {
            userNotesBlock = notesPrefix + String(rawNotes.prefix(notesBudget))
        }
    }
    let headerWithNotes = clampedBase + userNotesBlock
    let header = (!membersLine.isEmpty && headerWithNotes.count + membersLine.count <= maxHeaderArea)
        ? (clampedBase + membersLine + userNotesBlock + transcriptHeader)
        : (headerWithNotes + transcriptHeader)
    let bodyBudget = max(0, fastProfileMaxChars - header.count)
    let rawTranscript = (req["transcript"] as? String ?? "")
    let trimmedTranscript = compactProfileTranscriptTail(rawTranscript, maxChars: bodyBudget)
    let body = trimmedTranscript.isEmpty ? String(placeholder.prefix(bodyBudget)) : trimmedTranscript
    let prompt = String((header + body).prefix(fastProfileMaxChars))

    let strSchema = DynamicGenerationSchema(type: String.self)
    let boolSchema = DynamicGenerationSchema(type: Bool.self)
    let strArrSchema = DynamicGenerationSchema(arrayOf: strSchema)
    let catSchema = DynamicGenerationSchema(name: "ProfileCategory", anyOf: profileCategories)
    let relSchema = DynamicGenerationSchema(name: "ProfileRelevance", anyOf: profileRelevances)
    let hintsSchema = DynamicGenerationSchema(
        name: "ExtractHints",
        properties: [
            DynamicGenerationSchema.Property(name: "has_actions", schema: boolSchema),
            DynamicGenerationSchema.Property(name: "has_receipts", schema: boolSchema),
            DynamicGenerationSchema.Property(name: "has_events", schema: boolSchema),
        ]
    )
    let root = DynamicGenerationSchema(
        name: "ChatProfileOutput",
        properties: [
            DynamicGenerationSchema.Property(name: "category", schema: catSchema),
            DynamicGenerationSchema.Property(name: "relevance", schema: relSchema),
            DynamicGenerationSchema.Property(name: "summary", description: "1-2 concise factual sentences describing this chat and Me's role.", schema: strSchema),
            DynamicGenerationSchema.Property(name: "entities", description: "0-12 concise canonical project, org, building, or topic names.", schema: strArrSchema),
            DynamicGenerationSchema.Property(name: "extract_hints", schema: hintsSchema),
            DynamicGenerationSchema.Property(name: "rationale", description: "1 short sentence citing timing, participation, and content clues.", schema: strSchema),
        ]
    )
    let instructions = "You classify a WhatsApp chat for a private, strictly local personal archive using structural stats, members, and transcript. Match Hong Kong Traditional Chinese or English naturally. Menus/promos/newsletters/broadcasts where Me rarely engages must be broadcast_info (noise or low). Casual jokes/memes -> community_banter. Active work/projects -> work_project. Family/household -> family_household. Banks/bills/receipts -> finance_admin. Shops/bookings/clinics -> vendor_service. 1:1 friendships -> personal. Capture distinct ongoing threads and specific entities for multi-topic chats."

    let t0 = nowMs()
    do {
        let schema = try GenerationSchema(root: root, dependencies: [])
        let session = LanguageModelSession(instructions: instructions)
        let options = GenerationOptions(sampling: .greedy, maximumResponseTokens: 700)
        let response = try await session.respond(
            to: prompt,
            schema: schema,
            includeSchemaInPrompt: true,
            options: options
        )
        guard let jsonData = response.content.jsonString.data(using: .utf8),
              let parsed = try JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            emitLine(["chat_jid": chatJid, "task": "profile_chat", "engine": engineId, "error": "Failed to parse generated JSON object"])
            return
        }
        let rawCat = (parsed["category"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let category = profileCategories.contains(rawCat) ? rawCat : "personal"
        let rawRel = (parsed["relevance"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let relevance = profileRelevances.contains(rawRel) ? rawRel : "low"
        let summary = (parsed["summary"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let entities = sanitizeEntities(parsed["entities"], limit: 12)
        let rawHints = parsed["extract_hints"] as? [String: Any] ?? [:]
        let extractHints: [String: Bool] = [
            "has_actions": sanitizeBool(rawHints["has_actions"]),
            "has_receipts": sanitizeBool(rawHints["has_receipts"]),
            "has_events": sanitizeBool(rawHints["has_events"]),
        ]
        let rationale = (parsed["rationale"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        emitLine([
            "chat_jid": chatJid,
            "task": "profile_chat",
            "engine": engineId,
            "category": category,
            "relevance": relevance,
            "summary": summary,
            "entities": entities,
            "data_json": [
                "extract_hints": extractHints,
                "rationale": rationale,
            ],
            "elapsed_ms": Int((nowMs() - t0).rounded()),
        ])
    } catch let genErr as LanguageModelSession.GenerationError {
        emitFMGenerationError(
            base: ["chat_jid": chatJid, "task": "profile_chat", "engine": engineId],
            genErr: genErr
        )
    } catch {
        emitLine(["chat_jid": chatJid, "task": "profile_chat", "engine": engineId, "error": "\(error)"])
    }
}

@available(macOS 26.0, *)
func handleAppleAssignTopics(req: [String: Any], engineId: String) async {
    let chatJid = (req["chat_jid"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let chatName = (req["chat_name"] as? String ?? chatJid).trimmingCharacters(in: .whitespacesAndNewlines)
    let chatType = (req["chat_type"] as? String ?? "dm").trimmingCharacters(in: .whitespacesAndNewlines)

    guard !chatJid.isEmpty else {
        emitLine(["chat_jid": chatJid, "task": "assign_topics", "engine": engineId, "error": "Missing chat_jid"])
        return
    }

    let rawTopics = req["topics"] as? [[String: Any]] ?? []
    var allowedTopicIds = Set<String>()
    var dirLines: [String] = []
    var dirUsed = 0
    for topic in rawTopics {
        let tid = (topic["topic_id"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if tid.isEmpty || allowedTopicIds.contains(tid) { continue }
        let name = (topic["name"] as? String ?? tid)
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let kind = (topic["kind"] as? String ?? "other").trimmingCharacters(in: .whitespacesAndNewlines)
        var summary = (topic["summary"] as? String ?? "")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if summary.count > 120 {
            summary = String(summary.prefix(117)) + "..."
        }
        let line = summary.isEmpty ? "- \(tid) | \(name) | \(kind)" : "- \(tid) | \(name) | \(kind): \(summary)"
        let cost = dirLines.isEmpty ? line.count : (line.count + 1)
        if dirUsed + cost > fastTopicsDirectoryMaxChars { continue }
        dirLines.append(line)
        dirUsed += cost
        allowedTopicIds.insert(tid)
    }

    if allowedTopicIds.isEmpty {
        emitLine([
            "chat_jid": chatJid,
            "task": "assign_topics",
            "engine": engineId,
            "assignments": [],
            "elapsed_ms": 0,
        ])
        return
    }

    let model = SystemLanguageModel.default
    guard case .available = model.availability else {
        emitLine([
            "chat_jid": chatJid,
            "task": "assign_topics",
            "engine": engineId,
            "error": "SystemLanguageModel unavailable: \(model.availability)",
        ])
        return
    }

    var profileJson = "{}"
    if let profile = req["profile"], JSONSerialization.isValidJSONObject(profile),
       let data = try? JSONSerialization.data(withJSONObject: profile, options: []),
       let s = String(data: data, encoding: .utf8) {
        profileJson = s
    }
    let userNotesBlock = formatUserNotesBlock(req["user_notes"])
    let prompt = """
    Chat name: \(chatName)
    Chat type: \(chatType)
    Profile: \(profileJson)
    Topics directory:
    \(dirLines.joined(separator: "\n"))\(userNotesBlock)
    """

    let strSchema = DynamicGenerationSchema(type: String.self)
    let doubleSchema = DynamicGenerationSchema(type: Double.self)
    let itemSchema = DynamicGenerationSchema(
        name: "TopicAssignment",
        properties: [
            DynamicGenerationSchema.Property(name: "topic_id", description: "Exact topic_id from the directory.", schema: strSchema),
            DynamicGenerationSchema.Property(name: "role", description: "Short role label for this chat within the topic.", schema: strSchema),
            DynamicGenerationSchema.Property(name: "confidence", description: "Confidence score from 0.0 to 1.0.", schema: doubleSchema),
        ]
    )
    let root = DynamicGenerationSchema(
        name: "AssignTopicsOutput",
        properties: [
            DynamicGenerationSchema.Property(
                name: "assignments",
                description: "0 to 3 matching topics from the directory; empty array if none fit.",
                schema: DynamicGenerationSchema(arrayOf: itemSchema)
            ),
        ]
    )
    let instructions = "Match this WhatsApp chat profile to 0-3 existing topics in the directory. Cite ONLY exact topic_id values present in the directory. Do not force unrelated chats into a topic; return assignments: [] when none genuinely match. Multi-topic chats may match multiple topics with specific role labels."

    let t0 = nowMs()
    do {
        let schema = try GenerationSchema(root: root, dependencies: [])
        let session = LanguageModelSession(instructions: instructions)
        let options = GenerationOptions(sampling: .greedy, maximumResponseTokens: 400)
        let response = try await session.respond(
            to: prompt,
            schema: schema,
            includeSchemaInPrompt: true,
            options: options
        )
        guard let jsonData = response.content.jsonString.data(using: .utf8),
              let parsed = try JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            emitLine(["chat_jid": chatJid, "task": "assign_topics", "engine": engineId, "error": "Failed to parse generated JSON object"])
            return
        }
        let rawAssignments = parsed["assignments"] as? [[String: Any]] ?? []
        var clean: [[String: Any]] = []
        var seen = Set<String>()
        for item in rawAssignments {
            let tid = (item["topic_id"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !allowedTopicIds.contains(tid) || seen.contains(tid) { continue }
            seen.insert(tid)
            let rawRole = (item["role"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let role = String(rawRole.prefix(80))
            let conf = clampConfidence(item["confidence"], defaultValue: 0.7)
            clean.append(["topic_id": tid, "role": role, "confidence": conf])
            if clean.count >= 3 { break }
        }
        emitLine([
            "chat_jid": chatJid,
            "task": "assign_topics",
            "engine": engineId,
            "assignments": clean,
            "elapsed_ms": Int((nowMs() - t0).rounded()),
        ])
    } catch let genErr as LanguageModelSession.GenerationError {
        emitFMGenerationError(
            base: ["chat_jid": chatJid, "task": "assign_topics", "engine": engineId],
            genErr: genErr
        )
    } catch {
        emitLine(["chat_jid": chatJid, "task": "assign_topics", "engine": engineId, "error": "\(error)"])
    }
}

@available(macOS 26.0, *)
func handleFoundationModels(req: [String: Any], engineId: String) async {
    let task = (req["task"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    if task == "profile_chat" {
        await handleAppleProfileChat(req: req, engineId: engineId)
        return
    }
    if task == "assign_topics" {
        await handleAppleAssignTopics(req: req, engineId: engineId)
        return
    }
    let chatJid = (req["chat_jid"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let windowKey = (req["window_key"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let langHint = (req["lang_hint"] as? String ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines)
    let chatName = (req["chat_name"] as? String ?? chatJid).trimmingCharacters(in: .whitespacesAndNewlines)

    guard !chatJid.isEmpty, !windowKey.isEmpty, !task.isEmpty else {
        emitLine([
            "chat_jid": chatJid,
            "window_key": windowKey,
            "task": task,
            "engine": engineId,
            "error": "Missing chat_jid, window_key, or task",
        ])
        return
    }

    let model = SystemLanguageModel.default
    guard case .available = model.availability else {
        emitLine([
            "chat_jid": chatJid,
            "window_key": windowKey,
            "task": task,
            "engine": engineId,
            "error": "SystemLanguageModel unavailable: \(model.availability)",
        ])
        return
    }

    let messages = req["messages"] as? [[String: Any]] ?? []
    var refMap: [String: String] = [:]
    var lines: [String] = []
    for (idx, msg) in messages.enumerated() {
        let sid = (msg["stanza_id"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !sid.isEmpty else { continue }
        let tag = "M\(idx + 1)"
        let ts = (msg["ts"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let sender = (msg["sender"] as? String ?? "Unknown").trimmingCharacters(in: .whitespacesAndNewlines)
        let text = (msg["text"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let mediaText = (msg["media_text"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        var bodyParts: [String] = []
        if !text.isEmpty { bodyParts.append(text) }
        if !mediaText.isEmpty { bodyParts.append("Media: \(mediaText)") }
        if bodyParts.isEmpty { continue }
        refMap[tag] = sid
        lines.append("[\(tag)] \(ts) \(sender): \(bodyParts.joined(separator: " | "))")
    }

    if lines.isEmpty {
        let (emptyData, emptyText) = sanitizeThreadOutput(task: task, raw: [:], refMap: refMap)
        emitLine([
            "chat_jid": chatJid,
            "window_key": windowKey,
            "task": task,
            "engine": engineId,
            "lang": langHint.isEmpty ? "auto" : langHint,
            "text": emptyText,
            "data_json": emptyData,
            "elapsed_ms": 0,
        ])
        return
    }

    let t0 = nowMs()
    do {
        let schema = try buildThreadSchema(task: task)
        let instructions = buildThreadInstructions(task: task, langHint: langHint)
        let prompt = """
        Chat: \(chatName)
        Window: \(windowKey)
        Transcript:
        \(lines.joined(separator: "\n"))
        """ + formatUserNotesBlock(req["user_notes"])
        let session = LanguageModelSession(instructions: instructions)
        let options = GenerationOptions(sampling: .greedy, maximumResponseTokens: 1200)
        let response = try await session.respond(
            to: prompt,
            schema: schema,
            includeSchemaInPrompt: true,
            options: options
        )
        let jsonStr = response.content.jsonString
        guard let jsonData = jsonStr.data(using: .utf8),
              let parsed = try JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            emitLine([
                "chat_jid": chatJid,
                "window_key": windowKey,
                "task": task,
                "engine": engineId,
                "error": "Failed to parse generated JSON object",
            ])
            return
        }
        let (sanitized, plainText) = sanitizeThreadOutput(task: task, raw: parsed, refMap: refMap)
        emitLine([
            "chat_jid": chatJid,
            "window_key": windowKey,
            "task": task,
            "engine": engineId,
            "lang": langHint.isEmpty ? "auto" : langHint,
            "text": plainText,
            "data_json": sanitized,
            "elapsed_ms": Int((nowMs() - t0).rounded()),
        ])
    } catch let genErr as LanguageModelSession.GenerationError {
        emitFMGenerationError(
            base: [
                "chat_jid": chatJid,
                "window_key": windowKey,
                "task": task,
                "engine": engineId,
            ],
            genErr: genErr
        )
    } catch {
        emitLine([
            "chat_jid": chatJid,
            "window_key": windowKey,
            "task": task,
            "engine": engineId,
            "error": "\(error)",
        ])
    }
}

@main
struct AppleEnrichCLI {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        var engineId = "apple-vision-26"
        var i = 0
        while i < args.count {
            if args[i] == "--engine-id", i + 1 < args.count {
                engineId = args[i + 1]
                i += 2
            } else {
                i += 1
            }
        }

        guard #available(macOS 26.0, *) else {
            emitLine(["engine": engineId, "error": "Requires macOS 26.0+"])
            exit(1)
        }

        while let line = readLine(strippingNewline: true) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { continue }
            guard let data = trimmed.data(using: .utf8),
                  let req = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                emitLine(["engine": engineId, "error": "Invalid JSONL request"])
                continue
            }
            if engineId == "apple-fm-26" {
                let reqTask = (req["task"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if reqTask == "contextual_qa" {
                    await handleContextualQA(req: req, engineId: engineId)
                } else {
                    await handleFoundationModels(req: req, engineId: engineId)
                }
                continue
            }
            guard let sha = req["sha256"] as? String,
                  let path = req["path"] as? String else {
                emitLine(["engine": engineId, "error": "Invalid JSONL request"])
                continue
            }
            let taskArr = (req["tasks"] as? [String]) ?? []
            let taskSet = Set(taskArr)
            if engineId.hasPrefix("apple-vision") {
                await handleVision(sha: sha, path: path, tasks: taskSet, engineId: engineId)
            } else if engineId.hasPrefix("apple-dictation:") || engineId.hasPrefix("apple-speech:") {
                if taskSet.contains("transcript") || taskSet.isEmpty {
                    await handleTranscript(sha: sha, path: path, engineId: engineId)
                }
            } else {
                emitLine(["sha256": sha, "engine": engineId, "error": "Unsupported engine_id: \(engineId)"])
            }
        }
    }
}
