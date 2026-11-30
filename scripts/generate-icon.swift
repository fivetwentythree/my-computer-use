#!/usr/bin/env swift
import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count == 2 else {
    fputs("Usage: generate-icon.swift <output.icns>\n", stderr)
    exit(2)
}

let outPath = CommandLine.arguments[1]
let tmpIconset = FileManager.default.temporaryDirectory
    .appendingPathComponent("MyComputerUse-\(UUID().uuidString.prefix(8)).iconset")
try FileManager.default.createDirectory(at: tmpIconset, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: tmpIconset) }

func renderIcon(size: Int) -> Data {
    let s = CGFloat(size)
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

    // macOS Big Sur+ squircle inset (approx 10% margin)
    let inset = s * 0.08
    let rect = CGRect(x: inset, y: inset, width: s - inset * 2, height: s - inset * 2)
    let corner = rect.width * 0.225
    let bgPath = CGPath(roundedRect: rect, cornerWidth: corner, cornerHeight: corner, transform: nil)

    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()
    let cs = CGColorSpaceCreateDeviceRGB()
    let grad = CGGradient(
        colorsSpace: cs,
        colors: [
            CGColor(red: 0.09, green: 0.13, blue: 0.22, alpha: 1.0),
            CGColor(red: 0.04, green: 0.06, blue: 0.11, alpha: 1.0),
        ] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawLinearGradient(
        grad,
        start: CGPoint(x: rect.midX, y: rect.maxY),
        end: CGPoint(x: rect.midX, y: rect.minY),
        options: []
    )
    ctx.restoreGState()

    // Subtle rim highlight
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(red: 0.35, green: 0.72, blue: 0.98, alpha: 0.35))
    ctx.setLineWidth(max(1.0, s * 0.015))
    ctx.strokePath()

    // Shield emblem representing hardened TCB
    let shield = CGMutablePath()
    let cx = s * 0.5
    let topY = s * 0.78
    let shoulderY = s * 0.68
    let midY = s * 0.44
    let botY = s * 0.21
    let halfW = s * 0.25
    shield.move(to: CGPoint(x: cx, y: topY))
    shield.addLine(to: CGPoint(x: cx + halfW, y: shoulderY))
    shield.addLine(to: CGPoint(x: cx + halfW, y: midY))
    shield.addQuadCurve(
        to: CGPoint(x: cx, y: botY),
        control: CGPoint(x: cx + halfW * 0.85, y: s * 0.29)
    )
    shield.addQuadCurve(
        to: CGPoint(x: cx - halfW, y: midY),
        control: CGPoint(x: cx - halfW * 0.85, y: s * 0.29)
    )
    shield.addLine(to: CGPoint(x: cx - halfW, y: shoulderY))
    shield.closeSubpath()

    ctx.saveGState()
    ctx.addPath(shield)
    ctx.clip()
    let shieldGrad = CGGradient(
        colorsSpace: cs,
        colors: [
            CGColor(red: 0.22, green: 0.74, blue: 0.97, alpha: 1.0),
            CGColor(red: 0.14, green: 0.39, blue: 0.92, alpha: 1.0),
        ] as CFArray,
        locations: [0.0, 1.0]
    )!
    ctx.drawLinearGradient(
        shieldGrad,
        start: CGPoint(x: cx, y: topY),
        end: CGPoint(x: cx, y: botY),
        options: []
    )
    ctx.restoreGState()

    // Crisp pointer triangle inside shield
    let cursor = CGMutablePath()
    let px = cx - s * 0.055
    let py = s * 0.61
    cursor.move(to: CGPoint(x: px, y: py))
    cursor.addLine(to: CGPoint(x: px, y: py - s * 0.22))
    cursor.addLine(to: CGPoint(x: px + s * 0.06, y: py - s * 0.165))
    cursor.addLine(to: CGPoint(x: px + s * 0.145, y: py - s * 0.165))
    cursor.closeSubpath()
    ctx.addPath(cursor)
    ctx.setFillColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.96))
    ctx.fillPath()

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
    let data = renderIcon(size: px)
    try data.write(to: tmpIconset.appendingPathComponent(name))
}

let proc = Process()
proc.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
proc.arguments = ["-c", "icns", tmpIconset.path, "-o", outPath]
try proc.run()
proc.waitUntilExit()
exit(proc.terminationStatus)
