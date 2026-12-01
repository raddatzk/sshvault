// Draws the sshvault app icon (a vault door with a keyhole) and writes app/icon/AppIcon.icns.
//
//   swift app/icon/make-icon.swift
//
// Pure CoreGraphics, no SF Symbols (their licence does not allow them in app icons).
import AppKit
import Foundation

let here = URL(fileURLWithPath: #filePath).deletingLastPathComponent()

func color(_ hex: UInt32, _ alpha: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: CGFloat((hex >> 16) & 0xff) / 255, green: CGFloat((hex >> 8) & 0xff) / 255,
            blue: CGFloat(hex & 0xff) / 255, alpha: alpha)
}

func linear(_ ctx: CGContext, _ colors: [CGColor], from: CGPoint, to: CGPoint) {
    let g = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB), colors: colors as CFArray, locations: nil)!
    ctx.drawLinearGradient(g, start: from, end: to, options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
}

/// Draws the icon on a 1024×1024 canvas (origin bottom left).
func draw(_ ctx: CGContext) {
    // Apple's grid: 824×824 body centred, corner radius ≈ 185.
    let body = CGRect(x: 100, y: 100, width: 824, height: 824)
    let bodyPath = CGPath(roundedRect: body, cornerWidth: 185, cornerHeight: 185, transform: nil)

    // Drop shadow under the body.
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: color(0x000000, 0.35))
    ctx.addPath(bodyPath)
    ctx.setFillColor(color(0x1A2333))
    ctx.fillPath()
    ctx.restoreGState()

    // Background: deep navy gradient.
    ctx.saveGState()
    ctx.addPath(bodyPath)
    ctx.clip()
    linear(ctx, [color(0x34476B), color(0x151C2B)], from: CGPoint(x: 512, y: 924), to: CGPoint(x: 512, y: 100))
    ctx.restoreGState()

    let c = CGPoint(x: 512, y: 512)

    // Door: brushed metal disc with a soft shadow.
    let door = CGRect(x: c.x - 300, y: c.y - 300, width: 600, height: 600)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: color(0x000000, 0.45))
    ctx.addEllipse(in: door)
    ctx.setFillColor(color(0xC9D1DC))
    ctx.fillPath()
    ctx.restoreGState()
    ctx.saveGState()
    ctx.addEllipse(in: door)
    ctx.clip()
    linear(ctx, [color(0xF4F6F9), color(0xAEB8C6)], from: CGPoint(x: 512, y: 812), to: CGPoint(x: 512, y: 212))
    ctx.restoreGState()

    // Recessed inner ring.
    let ring = door.insetBy(dx: 64, dy: 64)
    ctx.saveGState()
    ctx.addEllipse(in: ring)
    ctx.clip()
    linear(ctx, [color(0x9AA5B5), color(0xDCE2EA)], from: CGPoint(x: 512, y: 748), to: CGPoint(x: 512, y: 276))
    ctx.restoreGState()
    let face = ring.insetBy(dx: 18, dy: 18)
    ctx.saveGState()
    ctx.addEllipse(in: face)
    ctx.clip()
    linear(ctx, [color(0xEEF1F5), color(0xC2CAD6)], from: CGPoint(x: 512, y: 730), to: CGPoint(x: 512, y: 294))
    ctx.restoreGState()

    // Bolts around the door.
    for i in 0..<8 {
        let a = CGFloat(i) * .pi / 4 + .pi / 8
        let p = CGPoint(x: c.x + cos(a) * 268, y: c.y + sin(a) * 268)
        let bolt = CGRect(x: p.x - 15, y: p.y - 15, width: 30, height: 30)
        ctx.saveGState()
        ctx.addEllipse(in: bolt)
        ctx.clip()
        linear(ctx, [color(0x8A95A6), color(0x5C6676)], from: CGPoint(x: p.x, y: p.y + 15), to: CGPoint(x: p.x, y: p.y - 15))
        ctx.restoreGState()
    }

    // Keyhole in navy: circle and slot filled separately (one path would leave the overlap empty).
    ctx.setFillColor(color(0x18213A))
    ctx.fillEllipse(in: CGRect(x: c.x - 62, y: c.y + 6, width: 124, height: 124))
    ctx.move(to: CGPoint(x: c.x - 34, y: c.y + 40))
    ctx.addLine(to: CGPoint(x: c.x + 34, y: c.y + 40))
    ctx.addLine(to: CGPoint(x: c.x + 58, y: c.y - 140))
    ctx.addLine(to: CGPoint(x: c.x - 58, y: c.y - 140))
    ctx.closePath()
    ctx.fillPath()
}

func png(size: Int) -> Data {
    let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0,
                        space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.interpolationQuality = .high
    ctx.scaleBy(x: CGFloat(size) / 1024, y: CGFloat(size) / 1024)
    draw(ctx)
    let rep = NSBitmapImageRep(cgImage: ctx.makeImage()!)
    return rep.representation(using: .png, properties: [:])!
}

let iconset = FileManager.default.temporaryDirectory.appendingPathComponent("AppIcon-\(getpid()).iconset")
try? FileManager.default.removeItem(at: iconset)
try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
    try png(size: base).write(to: iconset.appendingPathComponent("icon_\(base)x\(base).png"))
    try png(size: base * 2).write(to: iconset.appendingPathComponent("icon_\(base)x\(base)@2x.png"))
}
try png(size: 1024).write(to: here.appendingPathComponent("AppIcon-1024.png"))
let out = here.appendingPathComponent("AppIcon.icns")
let p = Process()
p.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
p.arguments = ["-c", "icns", iconset.path, "-o", out.path]
try p.run()
p.waitUntilExit()
try? FileManager.default.removeItem(at: iconset)
print(p.terminationStatus == 0 ? "wrote \(out.path)" : "iconutil failed")
