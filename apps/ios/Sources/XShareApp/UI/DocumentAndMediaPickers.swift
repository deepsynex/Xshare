import PhotosUI
import SwiftUI
import UniformTypeIdentifiers
import UIKit

public struct DocumentPickerSheet: UIViewControllerRepresentable {
    public let contentTypes: [UTType]
    public let allowsMultiple: Bool
    public let onPicked: ([URL]) -> Void

    public init(contentTypes: [UTType], allowsMultiple: Bool = true, onPicked: @escaping ([URL]) -> Void) {
        self.contentTypes = contentTypes
        self.allowsMultiple = allowsMultiple
        self.onPicked = onPicked
    }

    public func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let opensFolder = contentTypes.contains(.folder)
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: contentTypes, asCopy: !opensFolder)
        picker.allowsMultipleSelection = allowsMultiple
        picker.delegate = context.coordinator
        return picker
    }

    public func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    public func makeCoordinator() -> Coordinator { Coordinator(onPicked: onPicked) }

    public final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPicked: ([URL]) -> Void
        init(onPicked: @escaping ([URL]) -> Void) { self.onPicked = onPicked }

        public func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            onPicked(urls)
        }
    }
}

private struct StagedMediaFile: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(contentType: .item) { item in
            SentTransferredFile(item.url)
        } importing: { received in
            let outbox = FileManager.default.temporaryDirectory.appendingPathComponent("xshare_media", isDirectory: true)
            try FileManager.default.createDirectory(at: outbox, withIntermediateDirectories: true)
            let dest = outbox.appendingPathComponent("\(UUID().uuidString.prefix(8))_\(received.file.lastPathComponent)")
            if FileManager.default.fileExists(atPath: dest.path) {
                try FileManager.default.removeItem(at: dest)
            }
            try FileManager.default.copyItem(at: received.file, to: dest)
            return StagedMediaFile(url: dest)
        }
    }
}

public enum MediaStagingHelper {
    public static func stagePhotoItems(_ items: [PhotosPickerItem]) async -> [URL] {
        let outbox = FileManager.default.temporaryDirectory.appendingPathComponent("xshare_media", isDirectory: true)
        try? FileManager.default.createDirectory(at: outbox, withIntermediateDirectories: true)
        var urls: [URL] = []
        for (idx, item) in items.enumerated() {
            if let staged = try? await item.loadTransferable(type: StagedMediaFile.self) {
                urls.append(staged.url)
            } else if let data = try? await item.loadTransferable(type: Data.self) {
                let ext = item.supportedContentTypes.first?.preferredFilenameExtension ?? "bin"
                let fileURL = outbox.appendingPathComponent("media_\(Int(Date().timeIntervalSince1970))_\(idx).\(ext)")
                try? data.write(to: fileURL)
                urls.append(fileURL)
            }
        }
        return urls
    }
}
