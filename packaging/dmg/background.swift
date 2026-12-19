// The background of the disk image window (scripts/make-dmg.sh): a light wash of the app's colour,
// an arrow from where the app's icon sits to where the Applications link sits, and a caption.
// Written at 1x and 2x; dmgbuild puts both into the image so Retina screens get the sharp one.
//
//   swift packaging/dmg/background.swift NAME ACCENT OUT_DIR     e.g. sshvault 2F4A80 build/dmg
//
// The geometry matches packaging/dmg/settings.py: a 640 × 400 pt window, 128 pt icons centred at
// (170, 190) and (470, 190), measured from the top left.
import AppKit

let args = CommandLine.arguments
guard args.count == 4, let rgb = UInt32(args[2], radix: 16) else {
    FileHandle.standardError.write("usage: background.swift NAME ACCENT(hex) OUT_DIR\n".data(using: .utf8)!)
    exit(2)
}
let name = args[1]
let out = URL(fileURLWithPath: args[3], isDirectory: true)
let accent = NSColor(srgbRed: CGFloat((rgb >> 16) & 0xFF) / 255, green: CGFloat((rgb >> 8) & 0xFF) / 255,
                     blue: CGFloat(rgb & 0xFF) / 255, alpha: 1)

let size = CGSize(width: 640, height: 400)

/// A point given from the top left, as Finder places icons, in AppKit's bottom-left coordinates.
func top(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: x, y: size.height - y) }

func mix(_ color: NSColor, _ amount: CGFloat) -> NSColor {
    NSColor.white.blended(withFraction: amount, of: color) ?? color
}

func draw() {
    // A soft wash: white at the top, a breath of the app's colour at the bottom.
    NSGradient(colors: [mix(accent, 0.03), mix(accent, 0.14)])!
        .draw(in: CGRect(origin: .zero, size: size), angle: -90)

    // A faint disc behind each icon, so the two read as a pair.
    for center in [top(170, 190), top(470, 190)] {
        let radius: CGFloat = 92
        accent.withAlphaComponent(0.08).setFill()
        NSBezierPath(ovalIn: CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2)).fill()
    }

    // The arrow between the icons: a gentle arc, its head along the arc's last direction.
    let start = top(266, 194), end = top(374, 194)
    let control1 = CGPoint(x: start.x + 30, y: start.y + 22), control2 = CGPoint(x: end.x - 30, y: end.y + 22)
    let arc = NSBezierPath()
    arc.move(to: start)
    arc.curve(to: end, controlPoint1: control1, controlPoint2: control2)
    arc.lineWidth = 4.5
    arc.lineCapStyle = .round
    accent.withAlphaComponent(0.9).setStroke()
    arc.stroke()
    let back = atan2(control2.y - end.y, control2.x - end.x)
    let head = NSBezierPath()
    for side in [-1.0, 1.0] {
        let angle = back + side * .pi / 5
        head.move(to: end)
        head.line(to: CGPoint(x: end.x + 15 * cos(angle), y: end.y + 15 * sin(angle)))
    }
    head.lineWidth = 4.5
    head.lineCapStyle = .round
    head.stroke()

    // The caption under the icons and their labels.
    let caption = "Drag \(name) to Applications to install it"
    let style = NSMutableParagraphStyle()
    style.alignment = .center
    let attributes: [NSAttributedString.Key: Any] = [
        .font: NSFont.systemFont(ofSize: 14, weight: .medium),
        .foregroundColor: NSColor(white: 0.35, alpha: 1),
        .paragraphStyle: style,
    ]
    (caption as NSString).draw(in: CGRect(x: 0, y: 78, width: size.width, height: 22), withAttributes: attributes)
}

func write(scale: CGFloat, to file: String) throws {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * scale), pixelsHigh: Int(size.height * scale),
                               bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = size
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    draw()
    NSGraphicsContext.restoreGraphicsState()
    try rep.representation(using: .png, properties: [:])!.write(to: out.appendingPathComponent(file))
}

try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
try write(scale: 1, to: "background.png")
try write(scale: 2, to: "background@2x.png")
