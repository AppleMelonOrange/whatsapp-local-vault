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
                  let req = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let sha = req["sha256"] as? String,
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
