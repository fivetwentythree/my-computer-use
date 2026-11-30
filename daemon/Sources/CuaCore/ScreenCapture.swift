import CoreGraphics
import CuaPeerAuthC
import Foundation
import ImageIO
import ScreenCaptureKit
import UniformTypeIdentifiers

public struct EncodedScreenshot: Sendable {
    public let data: Data
    public let mimeType: String
    public let width: Int
    public let height: Int
}

public actor WindowScreenshotter {
    private var cachedContent: SCShareableContent?
    private var cachedAt: ContinuousClock.Instant?
    private let cacheTTL: Duration = .milliseconds(1500)

    public init() {}

    public func capture(
        windowID: CGWindowID,
        expectedPID: pid_t,
        windowBounds: CGRect,
        secureFieldRects: [CGRect],
        maxDimension: Int,
        jpegQuality: Double
    ) async throws -> EncodedScreenshot? {
        if cua_is_secure_event_input_enabled() {
            throw SecurityError.secureInputActive
        }
        guard
            TargetProcessVerifier.verifyWindowOwnership(
                windowID: windowID, expectedPID: expectedPID)
        else {
            throw SecurityError.targetVerificationFailed(
                "window \(windowID) ownership changed before capture")
        }

        let content = try await shareableContent()
        guard let scWindow = content.windows.first(where: { $0.windowID == windowID }) else {
            return nil
        }

        let srcW = max(1.0, scWindow.frame.width)
        let srcH = max(1.0, scWindow.frame.height)
        let longest = max(srcW, srcH)
        let scale = min(1.0, Double(maxDimension) / longest)
        let targetW = max(1, Int((srcW * scale).rounded()))
        let targetH = max(1, Int((srcH * scale).rounded()))

        let config = SCStreamConfiguration()
        config.width = targetW
        config.height = targetH
        config.showsCursor = false
        config.scalesToFit = true
        config.ignoreShadowsSingleWindow = true

        let filter = SCContentFilter(desktopIndependentWindow: scWindow)
        let rawImage = try await SCScreenshotManager.captureImage(
            contentFilter: filter,
            configuration: config
        )

        if cua_is_secure_event_input_enabled() {
            throw SecurityError.secureInputActive
        }

        let finalImage: CGImage
        if secureFieldRects.isEmpty {
            finalImage = rawImage
        } else {
            finalImage =
                Self.maskRects(
                    in: rawImage,
                    windowBounds: windowBounds,
                    localRects: secureFieldRects
                ) ?? rawImage
        }

        guard let encoded = Self.encodeJPEG(finalImage, quality: jpegQuality) else {
            return nil
        }
        return EncodedScreenshot(
            data: encoded,
            mimeType: "image/jpeg",
            width: finalImage.width,
            height: finalImage.height
        )
    }

    private func shareableContent() async throws -> SCShareableContent {
        let now = ContinuousClock.now
        if let cachedContent, let cachedAt, cachedAt.duration(to: now) < cacheTTL {
            return cachedContent
        }
        let fresh = try await SCShareableContent.excludingDesktopWindows(
            true,
            onScreenWindowsOnly: true
        )
        cachedContent = fresh
        cachedAt = now
        return fresh
    }

    private static let rgbColorSpace = CGColorSpaceCreateDeviceRGB()
    private static let blackColor = CGColor(red: 0, green: 0, blue: 0, alpha: 1)

    public static func maskRects(
        in image: CGImage,
        windowBounds: CGRect,
        localRects: [CGRect]
    ) -> CGImage? {
        guard windowBounds.width > 0, windowBounds.height > 0 else { return nil }
        return autoreleasepool {
            let w = image.width
            let h = image.height
            guard
                let ctx = unsafe CGContext(
                    data: nil,
                    width: w,
                    height: h,
                    bitsPerComponent: 8,
                    bytesPerRow: 0,
                    space: rgbColorSpace,
                    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
                )
            else { return nil }

            ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
            ctx.setFillColor(blackColor)

            let scaleX = Double(w) / Double(windowBounds.width)
            let scaleY = Double(h) / Double(windowBounds.height)
            for rect in localRects {
                // AX coordinates are top-left origin; CGContext is bottom-left origin.
                let x = (Double(rect.origin.x) * scaleX) - 2.0
                let yTop = (Double(rect.origin.y) * scaleY) - 2.0
                let rw = (Double(rect.size.width) * scaleX) + 4.0
                let rh = (Double(rect.size.height) * scaleY) + 4.0
                let cgY = Double(h) - yTop - rh
                ctx.fill(CGRect(x: x, y: cgY, width: rw, height: rh))
            }
            return ctx.makeImage()
        }
    }

    public static func encodeJPEG(_ image: CGImage, quality: Double) -> Data? {
        autoreleasepool {
            guard let out = NSMutableData(capacity: 64 * 1024),
                let dest = CGImageDestinationCreateWithData(
                    out,
                    UTType.jpeg.identifier as CFString,
                    1,
                    nil
                )
            else { return nil }
            let opts: [CFString: Any] = [kCGImageDestinationLossyCompressionQuality: quality]
            CGImageDestinationAddImage(dest, image, opts as CFDictionary)
            guard CGImageDestinationFinalize(dest) else { return nil }
            return out as Data
        }
    }
}
