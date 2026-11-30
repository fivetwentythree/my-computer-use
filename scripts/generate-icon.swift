#!/usr/bin/env swift
import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count == 3 else {
    fputs("Usage: generate-icon.swift <source.png> <output.icns>\n", stderr)
    exit(2)
}

let srcPath = CommandLine.arguments[1]
let outPath = CommandLine.arguments[2]

guard let srcData = try? Data(contentsOf: URL(fileURLWithPath: srcPath)),
    let srcRep = NSBitmapImageRep(data: srcData),
    let srcCG = srcRep.cgImage
else {
    fputs("Failed to load source icon image at \(srcPath)\n", stderr)
    exit(1)
}

let tmpIconset = FileManager.default.temporaryDirectory
    .appendingPathComponent("MyComputerUse-\(UUID().uuidString.prefix(8)).iconset")
try FileManager.default.createDirectory(at: tmpIconset, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: tmpIconset) }

func resizePNG(image: CGImage, size: Int) -> Data {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: size,
        pixelsHigh: size,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: size * 4,
        bitsPerPixel: 32
    )!
    NSGraphicsContext.saveGraphicsState()
    let gctx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.current = gctx
    let ctx = gctx.cgContext
    ctx.interpolationQuality = .high
    ctx.draw(image, in: CGRect(x: 0, y: 0, width: size, height: size))
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let sizes: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, px) in sizes {
    let data = resizePNG(image: srcCG, size: px)
    try data.write(to: tmpIconset.appendingPathComponent(name))
}

let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", tmpIconset.path, "-o", outPath]
try proc.run()
proc.waitUntilExit()
exit(proc.terminationStatus)
