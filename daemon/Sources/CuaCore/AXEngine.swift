import AppKit
import ApplicationServices
import CoreGraphics
import CuaPeerAuthC
import Foundation

private struct AXElementKey: Hashable {
    let element: AXUIElement
    static func == (lhs: Self, rhs: Self) -> Bool { CFEqual(lhs.element, rhs.element) }
    func hash(into hasher: inout Hasher) { hasher.combine(CFHash(element)) }
}

public enum AXCachedAttribute {
    case value(CFTypeRef)
    case absent

    var cfValue: CFTypeRef? {
        if case .value(let v) = self { return v }
        return nil
    }
}

public final class AXBatchReadCache {
    // Deliberately excludes AXValue and AXSelectedText so AXSecureTextField
    // values are never fetched prior to checking AXSubrole.
    public static let batchAttributeNames: [String] = [
        kAXRoleAttribute,
        kAXSubroleAttribute,
        kAXTitleAttribute,
        kAXDescriptionAttribute,
        kAXIdentifierAttribute,
        kAXEnabledAttribute,
        kAXFocusedAttribute,
        kAXPositionAttribute,
        kAXSizeAttribute,
        kAXChildrenAttribute,
        kAXRowsAttribute,
        "AXVisibleChildren",
    ]

    nonisolated(unsafe) private static let batchCFArray: CFArray = batchAttributeNames as CFArray
    private static let secureSubrole = "AXSecureTextField"

    private var attributes: [AXElementKey: [String: AXCachedAttribute]] = [:]
    private var prefetched: Set<AXElementKey> = []
    private var actionsCache: [AXElementKey: [String]] = [:]
    public private(set) var ipcCalls: Int = 0

    private let readBatchFn: (AXUIElement) -> [String: AXCachedAttribute]
    private let readSingleFn: (AXUIElement, String) -> (AXError, CFTypeRef?)
    private let readActionsFn: (AXUIElement) -> (AXError, [String]?)

    public init(
        expectedNodes: Int = 256,
        readBatch: ((AXUIElement) -> [String: AXCachedAttribute])? = nil,
        readSingle: ((AXUIElement, String) -> (AXError, CFTypeRef?))? = nil,
        readActions: ((AXUIElement) -> (AXError, [String]?))? = nil
    ) {
        self.attributes.reserveCapacity(expectedNodes)
        self.prefetched.reserveCapacity(expectedNodes)
        self.actionsCache.reserveCapacity(expectedNodes)
        self.readBatchFn = readBatch ?? Self.liveReadBatch
        self.readSingleFn = readSingle ?? Self.liveReadSingle
        self.readActionsFn = readActions ?? Self.liveReadActions
    }

    public func value(_ element: AXUIElement, _ name: String) -> CFTypeRef? {
        let key = AXElementKey(element: element)
        if prefetched.insert(key).inserted {
            ipcCalls += 1
            attributes[key] = readBatchFn(element)
        }
        if name == kAXValueAttribute || name == kAXSelectedTextAttribute {
            if let subrole = attributes[key]?[kAXSubroleAttribute]?.cfValue as? String,
                subrole == Self.secureSubrole
            {
                return nil
            }
        }
        if let cached = attributes[key]?[name] {
            return cached.cfValue
        }
        ipcCalls += 1
        let (err, val) = readSingleFn(element, name)
        if err == .success, let val {
            attributes[key, default: [:]][name] = .value(val)
            return val
        }
        if err == .attributeUnsupported || err == .noValue {
            attributes[key, default: [:]][name] = .absent
        }
        return nil
    }

    public func actions(_ element: AXUIElement) -> [String] {
        let key = AXElementKey(element: element)
        if let cached = actionsCache[key] { return cached }
        ipcCalls += 1
        let (err, names) = readActionsFn(element)
        if err == .success {
            let list = names ?? []
            actionsCache[key] = list
            return list
        }
        return []
    }

    public static func decodeBatch(
        _ raw: [AnyObject],
        names: [String] = batchAttributeNames
    ) -> [String: AXCachedAttribute] {
        guard raw.count == names.count else { return [:] }
        var out: [String: AXCachedAttribute] = [:]
        out.reserveCapacity(names.count)
        for (name, obj) in zip(names, raw) {
            if CFGetTypeID(obj) == AXValueGetTypeID() {
                let axVal = obj as! AXValue
                if AXValueGetType(axVal) == .axError {
                    var err = AXError.success
                    let ok = unsafe AXValueGetValue(axVal, .axError, &err)
                    if ok && (err == .attributeUnsupported || err == .noValue) {
                        out[name] = .absent
                    }
                    continue
                }
            }
            if obj is NSNull { continue }
            out[name] = .value(obj)
        }
        return out
    }

    private static func liveReadBatch(_ element: AXUIElement) -> [String: AXCachedAttribute] {
        var rawValues: CFArray?
        let err = unsafe AXUIElementCopyMultipleAttributeValues(
            element,
            batchCFArray,
            AXCopyMultipleAttributeOptions(),
            &rawValues
        )
        guard err == .success, let arr = rawValues as? [AnyObject] else { return [:] }
        return decodeBatch(arr)
    }

    private static func liveReadSingle(_ element: AXUIElement, _ name: String) -> (
        AXError, CFTypeRef?
    ) {
        var val: CFTypeRef?
        let err = unsafe AXUIElementCopyAttributeValue(element, name as CFString, &val)
        return (err, val)
    }

    private static func liveReadActions(_ element: AXUIElement) -> (AXError, [String]?) {
        var raw: CFArray?
        let err = unsafe AXUIElementCopyActionNames(element, &raw)
        return (err, raw as? [String])
    }
}

public struct StoredElement: @unchecked Sendable {
    public let summary: ElementSummary
    public let axElement: AXUIElement
    public let nodeHash: UInt64
}

public struct CapturedSnapshot: @unchecked Sendable {
    public let snapshotId: String
    public let target: VerifiedTargetApp
    public let windowId: CGWindowID
    public let windowTitle: String
    public let windowBounds: CGRect
    public let windowOnScreen: Bool
    public let treeHash: UInt64
    public let elements: ContiguousArray<StoredElement>
    public let secureFieldRects: [CGRect]
    public let axIpcCalls: Int
    public let captureMs: Double
}

public struct WindowDescriptor: Sendable {
    public let windowId: CGWindowID
    public let title: String
    public let bounds: CGRect
    public let layer: Int
    public let onScreen: Bool

    public var jsonValue: JsonValue {
        .object([
            "window_id": .int(Int64(windowId)),
            "title": .string(title),
            "bounds": .array([
                .double(bounds.origin.x), .double(bounds.origin.y),
                .double(bounds.size.width), .double(bounds.size.height),
            ]),
            "layer": .int(Int64(layer)),
            "on_screen": .bool(onScreen),
        ])
    }
}

public enum AXEngineError: Error, Sendable {
    case noWindowFound(String)
    case axTimeout(String)
    case elementNotFound(Int)
    case staleFingerprint(String)
    case disabledControl(Int)
    case setValueNotSettable(Int)
    case setValueVerificationFailed(Int)
    case actionFailed(String)

    public var code: String {
        switch self {
        case .noWindowFound: return "no_window_found"
        case .axTimeout: return "ax_timeout"
        case .elementNotFound: return "element_not_found"
        case .staleFingerprint: return "stale_fingerprint"
        case .disabledControl: return "disabled_control"
        case .setValueNotSettable: return "not_settable"
        case .setValueVerificationFailed: return "readback_failed"
        case .actionFailed: return "action_failed"
        }
    }

    public var message: String {
        switch self {
        case .noWindowFound(let m): return m
        case .axTimeout(let m): return m
        case .elementNotFound(let i): return "Unknown element_index \(i)"
        case .staleFingerprint(let m): return m
        case .disabledControl(let i): return "Element \(i) is disabled; refusing interaction"
        case .setValueNotSettable(let i): return "Element \(i) AXValue is not settable"
        case .setValueVerificationFailed(let i):
            return "set_value read-back could not verify written value on element \(i)"
        case .actionFailed(let m): return m
        }
    }
}

public enum AXEngine {
    private static let interactiveRoles: Set<String> = [
        kAXButtonRole, kAXCheckBoxRole, kAXRadioButtonRole, kAXPopUpButtonRole,
        kAXMenuButtonRole, kAXMenuItemRole, kAXTextFieldRole, "AXTextArea",
        kAXComboBoxRole, kAXSliderRole, kAXIncrementorRole, kAXTabGroupRole,
        "AXLink", kAXRowRole, kAXCellRole, kAXOutlineRole, kAXTableRole,
        kAXScrollAreaRole, kAXToolbarRole,
    ]

    public static func listWindows(for pid: pid_t) -> [WindowDescriptor] {
        // Include off-Space / background app windows (not just optionOnScreenOnly) so
        // snapshots don't spuriously fail when a window briefly loses on-screen status.
        guard
            let list = CGWindowListCopyWindowInfo([.excludeDesktopElements], kCGNullWindowID)
                as? [[String: Any]]
        else { return [] }
        var out: [WindowDescriptor] = []
        for info in list {
            guard let owner = info[kCGWindowOwnerPID as String] as? NSNumber,
                owner.int32Value == pid,
                let num = info[kCGWindowNumber as String] as? NSNumber,
                let layer = info[kCGWindowLayer as String] as? Int,
                let boundsDict = info[kCGWindowBounds as String] as? NSDictionary,
                let bounds = CGRect(dictionaryRepresentation: boundsDict),
                bounds.width > 1, bounds.height > 1
            else { continue }
            let title = (info[kCGWindowName as String] as? String) ?? ""
            let onScreen = (info[kCGWindowIsOnscreen as String] as? NSNumber)?.boolValue ?? false
            out.append(
                WindowDescriptor(
                    windowId: CGWindowID(num.uint32Value),
                    title: title,
                    bounds: bounds,
                    layer: layer,
                    onScreen: onScreen
                )
            )
        }
        // Prefer on-screen normal-layer windows first while preserving Z-order within each group.
        let onScreenNormal = out.filter { $0.onScreen && $0.layer == 0 }
        let onScreenOther = out.filter { $0.onScreen && $0.layer != 0 }
        let offScreenNormal = out.filter { !$0.onScreen && $0.layer == 0 }
        return onScreenNormal + onScreenOther + offScreenNormal
    }

    public static func focusApp(
        target: VerifiedTargetApp,
        validateGuard: () throws -> Void
    ) throws -> (activated: Bool, raisedWindow: Bool, detail: String) {
        try validateGuard()
        guard let running = NSRunningApplication(processIdentifier: target.pid),
            !running.isTerminated
        else {
            throw AXEngineError.actionFailed("App '\(target.bundleID)' is no longer running")
        }
        let activated = running.activate()

        let appEl = AXUIElementCreateApplication(target.pid)
        AXUIElementSetMessagingTimeout(appEl, 1.5)
        var targetWin: AXUIElement?
        var winRef: CFTypeRef?
        if unsafe AXUIElementCopyAttributeValue(
            appEl, kAXFocusedWindowAttribute as CFString, &winRef) == .success,
            let winRef
        {
            targetWin = (winRef as! AXUIElement)
        } else {
            var winsRef: CFTypeRef?
            if unsafe AXUIElementCopyAttributeValue(
                appEl, kAXWindowsAttribute as CFString, &winsRef) == .success,
                let wins = winsRef as? [AXUIElement],
                let first = wins.first
            {
                targetWin = first
            }
        }

        var raisedWindow = false
        if let win = targetWin {
            var minRef: CFTypeRef?
            if unsafe AXUIElementCopyAttributeValue(
                win, kAXMinimizedAttribute as CFString, &minRef) == .success,
                (minRef as? Bool) == true
            {
                _ = AXUIElementSetAttributeValue(
                    win, kAXMinimizedAttribute as CFString, kCFBooleanFalse)
            }
            if AXUIElementPerformAction(win, kAXRaiseAction as CFString) == .success {
                raisedWindow = true
            }
        }
        Thread.sleep(forTimeInterval: 0.08)
        let detail =
            "Activated \(target.bundleID) (pid \(target.pid), frontmost=\(running.isActive), raised_window=\(raisedWindow))"
        return (activated || running.isActive, raisedWindow, detail)
    }

    public static func captureSnapshot(
        target: VerifiedTargetApp,
        requestedWindowId: CGWindowID?,
        treeMode: String,
        maxNodes: Int,
        maxDepth: Int,
        policy: DaemonPolicy,
        previousHashes: Set<UInt64>? = nil
    ) throws -> CapturedSnapshot {
        if cua_is_secure_event_input_enabled() {
            throw SecurityError.secureInputActive
        }
        let clock = ContinuousClock()
        let start = clock.now

        let appEl = AXUIElementCreateApplication(target.pid)
        AXUIElementSetMessagingTimeout(appEl, Float(policy.axTimeoutSeconds))

        let windows = listWindows(for: target.pid)
        let chosenCG: WindowDescriptor
        if let requestedWindowId {
            guard let found = windows.first(where: { $0.windowId == requestedWindowId }) else {
                throw AXEngineError.noWindowFound(
                    "Window \(requestedWindowId) not owned by \(target.bundleID)")
            }
            chosenCG = found
        } else {
            guard
                let best = windows.first(where: {
                    $0.onScreen && $0.layer == 0 && $0.bounds.width * $0.bounds.height >= 4000
                })
                    ?? windows.first(where: {
                        $0.layer == 0 && $0.bounds.width * $0.bounds.height >= 4000
                    })
                    ?? windows.first
            else {
                throw AXEngineError.noWindowFound(
                    "No window found for \(target.bundleID); call focus_app or open a document window"
                )
            }
            chosenCG = best
        }

        var rootWindow: AXUIElement?
        var winRef: CFTypeRef?
        let winErr = unsafe AXUIElementCopyAttributeValue(
            appEl, kAXFocusedWindowAttribute as CFString, &winRef)
        if winErr == .cannotComplete {
            throw AXEngineError.axTimeout("Target app '\(target.bundleID)' AX messaging timed out")
        }
        if winErr == .success, let w = winRef {
            rootWindow = (w as! AXUIElement)
        } else {
            var winsRef: CFTypeRef?
            let arrErr = unsafe AXUIElementCopyAttributeValue(
                appEl, kAXWindowsAttribute as CFString, &winsRef)
            if arrErr == .cannotComplete {
                throw AXEngineError.axTimeout(
                    "Target app '\(target.bundleID)' AX windows timed out")
            }
            if arrErr == .success, let arr = winsRef as? [AXUIElement], let first = arr.first {
                rootWindow = first
            }
        }
        guard let axWindow = rootWindow else {
            throw AXEngineError.noWindowFound("No AXWindow found for \(target.bundleID)")
        }

        AXUIElementSetMessagingTimeout(axWindow, Float(policy.axTimeoutSeconds))
        let cache = AXBatchReadCache(expectedNodes: min(maxNodes, 512))
        let windowTitleRaw = (cache.value(axWindow, kAXTitleAttribute) as? String) ?? chosenCG.title
        let windowTitle =
            policy.redactSecrets ? SecretScrubber.scrub(windowTitleRaw) : windowTitleRaw

        struct StackEntry {
            let element: AXUIElement
            let depth: Int
        }
        var stack: [StackEntry] = []
        stack.reserveCapacity(128)
        stack.append(StackEntry(element: axWindow, depth: 0))

        var visited = Set<AXElementKey>(minimumCapacity: min(maxNodes, 256))
        var elements = ContiguousArray<StoredElement>()
        elements.reserveCapacity(min(maxNodes, 256))
        var secureRects: [CGRect] = []
        var treeHash: UInt64 = 14_695_981_039_346_656_037
        let deadline = clock.now.advanced(by: .milliseconds(Int(policy.axTimeoutSeconds * 1000.0)))

        while let entry = stack.popLast(), elements.count < maxNodes {
            if clock.now >= deadline {
                throw AXEngineError.axTimeout(
                    "AX tree traversal exceeded \(policy.axTimeoutSeconds)s budget")
            }
            guard entry.depth <= maxDepth else { continue }
            let key = AXElementKey(element: entry.element)
            guard visited.insert(key).inserted else { continue }

            let role = (cache.value(entry.element, kAXRoleAttribute) as? String) ?? "AXUnknown"
            let subrole = cache.value(entry.element, kAXSubroleAttribute) as? String
            let isSecureField = (subrole == "AXSecureTextField")

            let localFrame = extractLocalFrame(
                element: entry.element,
                cache: cache,
                windowBounds: chosenCG.bounds
            )
            if isSecureField, let rect = localFrame, rect.width > 0, rect.height > 0 {
                secureRects.append(rect)
            }

            let rawTitle =
                (cache.value(entry.element, kAXTitleAttribute) as? String)
                ?? (cache.value(entry.element, kAXDescriptionAttribute) as? String)
            let title = rawTitle.map { policy.redactSecrets ? SecretScrubber.scrub($0) : $0 }
            let identifier = cache.value(entry.element, kAXIdentifierAttribute) as? String
            let enabled = (cache.value(entry.element, kAXEnabledAttribute) as? Bool) ?? true
            let focused = (cache.value(entry.element, kAXFocusedAttribute) as? Bool) ?? false

            let valueText: String?
            if isSecureField {
                valueText = nil
            } else if role == kAXTextFieldRole || role == "AXTextArea" || role == kAXStaticTextRole
                || role == kAXSliderRole || role == kAXCheckBoxRole
            {
                if let rawVal = cache.value(entry.element, kAXValueAttribute) {
                    let s = stringifyAXValue(rawVal)
                    valueText = s.map { policy.redactSecrets ? SecretScrubber.scrub($0) : $0 }
                } else {
                    valueText = nil
                }
            } else {
                valueText = nil
            }

            let needsActions =
                treeMode != "interactive"
                || interactiveRoles.contains(role)
                || role == kAXGroupRole
                || role == "AXUnknown"
                || focused
            let actions = needsActions ? cache.actions(entry.element) : []
            let includeNode: Bool
            if treeMode == "interactive" {
                includeNode =
                    interactiveRoles.contains(role) || !actions.isEmpty || focused || isSecureField
            } else {
                includeNode = true
            }

            let frameArray: [Double] =
                localFrame.map { [$0.origin.x, $0.origin.y, $0.size.width, $0.size.height] }
                ?? [0, 0, 0, 0]

            if includeNode {
                let nodeHash = computeNodeHash(
                    role: role,
                    subrole: subrole,
                    identifier: identifier,
                    title: title,
                    value: valueText,
                    enabled: enabled,
                    focused: focused,
                    frame: frameArray
                )
                treeHash = fnvMix(treeHash, nodeHash)
                let unchanged = (treeMode == "diff") && (previousHashes?.contains(nodeHash) == true)
                if !unchanged {
                    let idx = elements.count
                    let fp = ElementFingerprint(
                        role: role,
                        subrole: subrole,
                        identifier: identifier,
                        title: title,
                        windowId: chosenCG.windowId,
                        frame: frameArray
                    )
                    let summary = ElementSummary(
                        index: idx,
                        role: role,
                        subrole: subrole,
                        identifier: identifier,
                        title: title,
                        value: valueText,
                        enabled: enabled,
                        focused: focused,
                        actions: actions,
                        frame: frameArray,
                        fingerprint: fp
                    )
                    elements.append(
                        StoredElement(
                            summary: summary, axElement: entry.element, nodeHash: nodeHash))
                }
            }

            let children =
                (cache.value(entry.element, kAXChildrenAttribute) as? [AXUIElement])
                ?? (cache.value(entry.element, "AXVisibleChildren") as? [AXUIElement])
                ?? (cache.value(entry.element, kAXRowsAttribute) as? [AXUIElement])
                ?? []
            for child in children.reversed() {
                stack.append(StackEntry(element: child, depth: entry.depth + 1))
            }
        }

        let elapsed = start.duration(to: clock.now)
        let ms =
            Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds)
            / 1e15
        return CapturedSnapshot(
            snapshotId: "snap_\(UInt64.random(in: 1...UInt64.max))",
            target: target,
            windowId: chosenCG.windowId,
            windowTitle: windowTitle,
            windowBounds: chosenCG.bounds,
            windowOnScreen: chosenCG.onScreen,
            treeHash: treeHash,
            elements: elements,
            secureFieldRects: secureRects,
            axIpcCalls: cache.ipcCalls,
            captureMs: (ms * 100).rounded() / 100
        )
    }

    public static func verifyFingerprint(
        expected: ElementFingerprint,
        liveElement: AXUIElement,
        targetPID: pid_t,
        windowBounds: CGRect,
        frameTolerance: Double = 8.0
    ) throws {
        guard
            TargetProcessVerifier.verifyWindowOwnership(
                windowID: CGWindowID(expected.windowId),
                expectedPID: targetPID
            )
        else {
            throw AXEngineError.staleFingerprint(
                "Target window \(expected.windowId) is no longer owned by pid \(targetPID)")
        }

        let cache = AXBatchReadCache(expectedNodes: 1)
        let liveRole = (cache.value(liveElement, kAXRoleAttribute) as? String) ?? ""
        let liveSubrole = cache.value(liveElement, kAXSubroleAttribute) as? String
        let liveID = cache.value(liveElement, kAXIdentifierAttribute) as? String
        let liveEnabled = (cache.value(liveElement, kAXEnabledAttribute) as? Bool) ?? true

        guard liveRole == expected.role else {
            throw AXEngineError.staleFingerprint(
                "Role drifted: expected '\(expected.role)', live '\(liveRole)'")
        }
        guard liveSubrole == expected.subrole else {
            throw AXEngineError.staleFingerprint("Subrole drifted on \(expected.role)")
        }
        if let expectedID = expected.identifier, liveID != expectedID {
            throw AXEngineError.staleFingerprint(
                "Identifier drifted: expected '\(expectedID)', live '\(liveID ?? "nil")'")
        }
        guard liveEnabled else {
            throw AXEngineError.disabledControl(-1)
        }
        if let liveFrame = extractLocalFrame(
            element: liveElement, cache: cache, windowBounds: windowBounds),
            expected.frame.count == 4
        {
            let dx = abs(liveFrame.origin.x - expected.frame[0])
            let dy = abs(liveFrame.origin.y - expected.frame[1])
            let dw = abs(liveFrame.size.width - expected.frame[2])
            let dh = abs(liveFrame.size.height - expected.frame[3])
            if dx > frameTolerance || dy > frameTolerance || dw > frameTolerance
                || dh > frameTolerance
            {
                throw AXEngineError.staleFingerprint(
                    "Element frame drifted beyond \(frameTolerance)pt tolerance")
            }
        }
    }

    public static func performClick(
        snapshot: CapturedSnapshot,
        elementIndex: Int,
        explicitFingerprint: ElementFingerprint?,
        clickCount: Int,
        button: String,
        validateGuard: () throws -> Void
    ) throws -> (deliveryStatus: String, detail: String) {
        try validateGuard()
        guard elementIndex >= 0, elementIndex < snapshot.elements.count else {
            throw AXEngineError.elementNotFound(elementIndex)
        }
        let stored = snapshot.elements[elementIndex]
        guard stored.summary.enabled else {
            throw AXEngineError.disabledControl(elementIndex)
        }
        let fp = explicitFingerprint ?? stored.summary.fingerprint
        try verifyFingerprint(
            expected: fp,
            liveElement: stored.axElement,
            targetPID: snapshot.target.pid,
            windowBounds: snapshot.windowBounds
        )
        try validateGuard()

        let actions = stored.summary.actions
        let primaryAction: String? =
            if button == "right" {
                actions.first { $0.caseInsensitiveCompare(kAXShowMenuAction) == .orderedSame }
            } else {
                actions.first {
                    $0.caseInsensitiveCompare(kAXPressAction) == .orderedSame
                        || $0.caseInsensitiveCompare(kAXConfirmAction) == .orderedSame
                        || $0.caseInsensitiveCompare("AXOpen") == .orderedSame
                }
            }

        if let action = primaryAction {
            let count = max(1, min(clickCount, 3))
            for _ in 0..<count {
                try validateGuard()
                let err = AXUIElementPerformAction(stored.axElement, action as CFString)
                guard err == .success else {
                    throw AXEngineError.actionFailed(
                        "AXUIElementPerformAction(\(action)) failed: \(err.rawValue)")
                }
            }
            return ("verified_ax", "Executed \(action) x\(count)")
        }

        // Non-AX fallback: send targeted CGEvent.postToPid and honestly report
        // whether any observable state changed (never claim false success on dropped background clicks).
        guard fp.frame.count == 4 else {
            throw AXEngineError.actionFailed(
                "Element \(elementIndex) has no frame for event fallback")
        }
        let pt = CGPoint(
            x: snapshot.windowBounds.origin.x + fp.frame[0] + fp.frame[2] * 0.5,
            y: snapshot.windowBounds.origin.y + fp.frame[1] + fp.frame[3] * 0.5
        )
        let beforeFocused = readFocusedHash(pid: snapshot.target.pid)
        guard let src = CGEventSource(stateID: .combinedSessionState) else {
            throw AXEngineError.actionFailed("Unable to create CGEventSource")
        }
        let cgBtn: CGMouseButton = (button == "right") ? .right : .left
        let downType: CGEventType = (button == "right") ? .rightMouseDown : .leftMouseDown
        let upType: CGEventType = (button == "right") ? .rightMouseUp : .leftMouseUp
        let count = max(1, min(clickCount, 3))
        for i in 1...count {
            try validateGuard()
            guard
                let move = CGEvent(
                    mouseEventSource: src, mouseType: .mouseMoved, mouseCursorPosition: pt,
                    mouseButton: cgBtn),
                let down = CGEvent(
                    mouseEventSource: src, mouseType: downType, mouseCursorPosition: pt,
                    mouseButton: cgBtn),
                let up = CGEvent(
                    mouseEventSource: src, mouseType: upType, mouseCursorPosition: pt,
                    mouseButton: cgBtn)
            else {
                throw AXEngineError.actionFailed("Unable to allocate CGEvent")
            }
            down.setIntegerValueField(.mouseEventClickState, value: Int64(i))
            up.setIntegerValueField(.mouseEventClickState, value: Int64(i))
            move.postToPid(snapshot.target.pid)
            down.postToPid(snapshot.target.pid)
            up.postToPid(snapshot.target.pid)
        }
        Thread.sleep(forTimeInterval: 0.06)
        let afterFocused = readFocusedHash(pid: snapshot.target.pid)
        if afterFocused != beforeFocused {
            return ("verified_event", "CGEvent.postToPid caused focus change")
        }
        return (
            "delivered_unverified",
            "Posted CGEvent.postToPid to background pid \(snapshot.target.pid); no observable AX delta (target may drop background clicks)"
        )
    }

    public static func performSetValue(
        snapshot: CapturedSnapshot,
        elementIndex: Int,
        explicitFingerprint: ElementFingerprint?,
        value: String,
        validateGuard: () throws -> Void
    ) throws -> (deliveryStatus: String, detail: String) {
        try validateGuard()
        guard elementIndex >= 0, elementIndex < snapshot.elements.count else {
            throw AXEngineError.elementNotFound(elementIndex)
        }
        let stored = snapshot.elements[elementIndex]
        guard stored.summary.enabled else {
            throw AXEngineError.disabledControl(elementIndex)
        }
        let fp = explicitFingerprint ?? stored.summary.fingerprint
        try verifyFingerprint(
            expected: fp,
            liveElement: stored.axElement,
            targetPID: snapshot.target.pid,
            windowBounds: snapshot.windowBounds
        )

        var settable = DarwinBoolean(false)
        let settableErr = unsafe AXUIElementIsAttributeSettable(
            stored.axElement,
            kAXValueAttribute as CFString,
            &settable
        )
        guard settableErr == .success, settable.boolValue else {
            throw AXEngineError.setValueNotSettable(elementIndex)
        }

        try validateGuard()
        let writeErr = AXUIElementSetAttributeValue(
            stored.axElement,
            kAXValueAttribute as CFString,
            value as CFString
        )
        guard writeErr == .success else {
            throw AXEngineError.actionFailed(
                "AXUIElementSetAttributeValue failed: \(writeErr.rawValue)")
        }

        try verifySetValueReadBack(
            requested: value,
            elementIndex: elementIndex,
            read: {
                var val: CFTypeRef?
                let err = unsafe AXUIElementCopyAttributeValue(
                    stored.axElement,
                    kAXValueAttribute as CFString,
                    &val
                )
                return err == .success ? val : nil
            },
            validate: validateGuard
        )
        return ("verified_readback", "AXValue verified on element \(elementIndex)")
    }

    public static func performTypeText(
        target: VerifiedTargetApp,
        text: String,
        validateGuard: () throws -> Void
    ) throws -> (deliveryStatus: String, detail: String) {
        try validateGuard()
        guard !text.isEmpty, text.count <= 4096 else {
            throw AXEngineError.actionFailed("text length must be 1...4096")
        }
        let appEl = AXUIElementCreateApplication(target.pid)
        var focusedRef: CFTypeRef?
        let focusErr = unsafe AXUIElementCopyAttributeValue(
            appEl,
            kAXFocusedUIElementAttribute as CFString,
            &focusedRef
        )
        guard focusErr == .success, let focusedRef else {
            throw AXEngineError.actionFailed("No focused element in \(target.bundleID)")
        }
        let focused = focusedRef as! AXUIElement
        var subroleRef: CFTypeRef?
        let subErr = unsafe AXUIElementCopyAttributeValue(
            focused,
            kAXSubroleAttribute as CFString,
            &subroleRef
        )
        if subErr == .success, (subroleRef as? String) == "AXSecureTextField" {
            throw SecurityError.secureInputActive
        }

        let utf16 = Array(text.utf16)
        var offset = 0
        while offset < utf16.count {
            try validateGuard()
            let end = min(offset + 32, utf16.count)
            var chunk = Array(utf16[offset..<end])
            guard let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
                let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false)
            else {
                throw AXEngineError.actionFailed("Unable to allocate keyboard CGEvent")
            }
            unsafe chunk.withUnsafeMutableBufferPointer { buf in
                guard let base = buf.baseAddress else { return }
                unsafe down.keyboardSetUnicodeString(stringLength: buf.count, unicodeString: base)
                unsafe up.keyboardSetUnicodeString(stringLength: buf.count, unicodeString: base)
            }
            down.postToPid(target.pid)
            up.postToPid(target.pid)
            offset = end
        }
        return ("delivered_unverified", "Posted \(utf16.count) UTF-16 units via CGEvent.postToPid")
    }

    public struct AllowedKeySpec: Equatable, Sendable {
        public let canonical: String
        public let keyCode: CGKeyCode
        public let flags: CGEventFlags
    }

    private static let singleKeyCodes: [String: CGKeyCode] = [
        "return": 36, "enter": 36, "tab": 48, "space": 49, "backspace": 51,
        "escape": 53, "esc": 53, "left": 123, "right": 124, "down": 125, "up": 126,
        "delete": 117, "home": 115, "end": 119, "page_up": 116, "page_down": 121,
    ]

    // Strictly curated benign in-app editing/navigation chords.
    // Deliberately excludes OS-level, destructive, and clipboard chords (cmd+q/w/tab/space/c/v/x/s/p).
    private static let safeShiftKeyCodes: [String: CGKeyCode] = [
        "tab": 48, "return": 36, "enter": 36,
        "left": 123, "right": 124, "down": 125, "up": 126,
    ]

    private static let safeCmdKeyCodes: [String: CGKeyCode] = [
        "a": 0, "z": 6, "f": 3, "g": 5, "b": 11, "i": 34, "u": 32, "n": 45, "l": 37,
        "left": 123, "right": 124, "down": 125, "up": 126,
    ]

    private static let safeCmdShiftKeyCodes: [String: CGKeyCode] = [
        "z": 6, "g": 5, "left": 123, "right": 124, "down": 125, "up": 126,
    ]

    public static func parseAllowedKey(_ raw: String) -> AllowedKeySpec? {
        let parts =
            raw
            .split(separator: "+")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        guard let base = parts.last else { return nil }
        if parts.count == 1 {
            guard let code = singleKeyCodes[base] else { return nil }
            return AllowedKeySpec(canonical: base, keyCode: code, flags: [])
        }
        var hasCmd = false
        var hasShift = false
        for mod in parts.dropLast() {
            switch mod {
            case "cmd", "command", "meta":
                if hasCmd { return nil }
                hasCmd = true
            case "shift":
                if hasShift { return nil }
                hasShift = true
            default:
                // Control, Option/Alt, and unknown modifiers are blocked.
                return nil
            }
        }
        if hasCmd && hasShift {
            guard let code = safeCmdShiftKeyCodes[base] else { return nil }
            return AllowedKeySpec(
                canonical: "cmd+shift+\(base)",
                keyCode: code,
                flags: [.maskCommand, .maskShift]
            )
        }
        if hasCmd {
            guard let code = safeCmdKeyCodes[base] else { return nil }
            return AllowedKeySpec(canonical: "cmd+\(base)", keyCode: code, flags: [.maskCommand])
        }
        if hasShift {
            guard let code = safeShiftKeyCodes[base] else { return nil }
            return AllowedKeySpec(canonical: "shift+\(base)", keyCode: code, flags: [.maskShift])
        }
        return nil
    }

    public static func performPressKey(
        target: VerifiedTargetApp,
        key: String,
        validateGuard: () throws -> Void
    ) throws -> (deliveryStatus: String, detail: String) {
        try validateGuard()
        guard let spec = parseAllowedKey(key) else {
            throw AXEngineError.actionFailed(
                "Unsupported or blocked key '\(key)' (only safe navigation and allowlisted editing chords are permitted)"
            )
        }
        // Refuse posting keys into an AXSecureTextField.
        let appEl = AXUIElementCreateApplication(target.pid)
        var focusedRef: CFTypeRef?
        if unsafe AXUIElementCopyAttributeValue(
            appEl, kAXFocusedUIElementAttribute as CFString, &focusedRef) == .success,
            let focusedRef
        {
            let focused = focusedRef as! AXUIElement
            var subroleRef: CFTypeRef?
            if unsafe AXUIElementCopyAttributeValue(
                focused, kAXSubroleAttribute as CFString, &subroleRef) == .success,
                (subroleRef as? String) == "AXSecureTextField"
            {
                throw SecurityError.secureInputActive
            }
        }
        guard let down = CGEvent(keyboardEventSource: nil, virtualKey: spec.keyCode, keyDown: true),
            let up = CGEvent(keyboardEventSource: nil, virtualKey: spec.keyCode, keyDown: false)
        else {
            throw AXEngineError.actionFailed("Unable to allocate key CGEvent")
        }
        if !spec.flags.isEmpty {
            down.flags = spec.flags
            up.flags = spec.flags
        }
        down.postToPid(target.pid)
        up.postToPid(target.pid)
        return ("delivered_unverified", "Posted key '\(spec.canonical)' to pid \(target.pid)")
    }

    public static func performScroll(
        snapshot: CapturedSnapshot,
        elementIndex: Int,
        explicitFingerprint: ElementFingerprint?,
        direction: String,
        pages: Double,
        validateGuard: () throws -> Void
    ) throws -> (deliveryStatus: String, detail: String) {
        try validateGuard()
        guard elementIndex >= 0, elementIndex < snapshot.elements.count else {
            throw AXEngineError.elementNotFound(elementIndex)
        }
        guard pages.isFinite, pages > 0, pages <= 20 else {
            throw AXEngineError.actionFailed("pages must be in (0, 20]")
        }
        let stored = snapshot.elements[elementIndex]
        let fp = explicitFingerprint ?? stored.summary.fingerprint
        try verifyFingerprint(
            expected: fp,
            liveElement: stored.axElement,
            targetPID: snapshot.target.pid,
            windowBounds: snapshot.windowBounds
        )
        let dir = direction.lowercased()
        let axAction = "AXScroll\(dir.prefix(1).uppercased() + dir.dropFirst())ByPage"
        if stored.summary.actions.contains(where: {
            $0.caseInsensitiveCompare(axAction) == .orderedSame
        }) {
            let err = AXUIElementPerformAction(stored.axElement, axAction as CFString)
            if err == .success {
                return ("verified_ax", "Executed \(axAction)")
            }
        }
        let delta = Int32(max(1, Int((12.0 * pages).rounded())))
        let w1: Int32 = (dir == "up") ? delta : (dir == "down" ? -delta : 0)
        let w2: Int32 = (dir == "left") ? delta : (dir == "right" ? -delta : 0)
        guard w1 != 0 || w2 != 0 else {
            throw AXEngineError.actionFailed("Invalid scroll direction '\(direction)'")
        }
        guard
            let ev = CGEvent(
                scrollWheelEvent2Source: nil,
                units: .line,
                wheelCount: 2,
                wheel1: w1,
                wheel2: w2,
                wheel3: 0
            )
        else {
            throw AXEngineError.actionFailed("Unable to allocate scroll CGEvent")
        }
        ev.location = CGPoint(
            x: snapshot.windowBounds.origin.x + fp.frame[0] + fp.frame[2] * 0.5,
            y: snapshot.windowBounds.origin.y + fp.frame[1] + fp.frame[3] * 0.5
        )
        ev.postToPid(snapshot.target.pid)
        return ("delivered_unverified", "Posted scroll \(dir) (\(pages)p) via CGEvent.postToPid")
    }

    public static func setValueMatches(requested: String, actual: CFTypeRef?) -> Bool {
        guard let actual else { return false }
        if CFGetTypeID(actual) == CFStringGetTypeID(), let text = actual as? String {
            return requested.utf16.elementsEqual(text.utf16)
        }
        if CFGetTypeID(actual) == CFBooleanGetTypeID() {
            let expected: Bool?
            switch requested.lowercased() {
            case "true", "1": expected = true
            case "false", "0": expected = false
            default: expected = nil
            }
            return expected == CFBooleanGetValue((actual as! CFBoolean))
        }
        if CFGetTypeID(actual) == CFNumberGetTypeID(), let num = actual as? NSNumber {
            guard let lhs = normalizedDecimal(requested),
                let rhs = normalizedDecimal(num.stringValue)
            else { return false }
            return lhs == rhs
        }
        return false
    }

    public static func verifySetValueReadBack(
        requested: String,
        elementIndex: Int,
        read: () -> CFTypeRef?,
        validate: () throws -> Void,
        now: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        sleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }
    ) throws {
        let deadline = now() + 0.5
        while true {
            try validate()
            let matched = setValueMatches(requested: requested, actual: read())
            try validate()
            if matched { return }
            let remaining = deadline - now()
            guard remaining > 0 else {
                throw AXEngineError.setValueVerificationFailed(elementIndex)
            }
            sleep(min(0.04, remaining))
        }
    }

    private struct NormalizedDecimal: Equatable {
        let negative: Bool
        let digits: String
        let exponent: Int
    }

    private static func normalizedDecimal(_ text: String) -> NormalizedDecimal? {
        let parts = text.lowercased().split(separator: "e", omittingEmptySubsequences: false)
        guard let first = parts.first, parts.count <= 2 else { return nil }
        var mantissa = String(first)
        let negative = mantissa.first == "-"
        if mantissa.first == "-" || mantissa.first == "+" { mantissa.removeFirst() }
        let dec = mantissa.split(separator: ".", omittingEmptySubsequences: false)
        guard dec.count <= 2 else { return nil }
        let digits = dec.joined()
        guard !digits.isEmpty, digits.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) else { return nil }
        let explicitExp: Int
        if parts.count == 2 {
            guard let v = Int(parts[1]) else { return nil }
            explicitExp = v
        } else {
            explicitExp = 0
        }
        let frac = dec.count == 2 ? dec[1].count : 0
        let (exp1, ov1) = explicitExp.subtractingReportingOverflow(frac)
        guard !ov1 else { return nil }
        var sig = String(digits.drop { $0 == "0" })
        if sig.isEmpty { return NormalizedDecimal(negative: false, digits: "0", exponent: 0) }
        var trailing = 0
        while sig.last == "0" {
            sig.removeLast()
            trailing += 1
        }
        let (exp2, ov2) = exp1.addingReportingOverflow(trailing)
        guard !ov2 else { return nil }
        return NormalizedDecimal(negative: negative, digits: sig, exponent: exp2)
    }

    private static func extractLocalFrame(
        element: AXUIElement,
        cache: AXBatchReadCache,
        windowBounds: CGRect
    ) -> CGRect? {
        guard let posObj = cache.value(element, kAXPositionAttribute),
            let sizeObj = cache.value(element, kAXSizeAttribute),
            CFGetTypeID(posObj) == AXValueGetTypeID(),
            CFGetTypeID(sizeObj) == AXValueGetTypeID()
        else { return nil }
        var pos = CGPoint.zero
        var size = CGSize.zero
        let okPos = unsafe AXValueGetValue(posObj as! AXValue, .cgPoint, &pos)
        let okSize = unsafe AXValueGetValue(sizeObj as! AXValue, .cgSize, &size)
        guard okPos && okSize else { return nil }
        return CGRect(
            x: pos.x - windowBounds.origin.x,
            y: pos.y - windowBounds.origin.y,
            width: size.width,
            height: size.height
        )
    }

    private static func stringifyAXValue(_ raw: CFTypeRef) -> String? {
        if CFGetTypeID(raw) == CFStringGetTypeID(), let s = raw as? String {
            return s.count > 500 ? String(s.prefix(500)) + "..." : s
        }
        if let n = raw as? NSNumber { return n.stringValue }
        return nil
    }

    private static func readFocusedHash(pid: pid_t) -> UInt64 {
        let appEl = AXUIElementCreateApplication(pid)
        var focused: CFTypeRef?
        let err = unsafe AXUIElementCopyAttributeValue(
            appEl, kAXFocusedUIElementAttribute as CFString, &focused)
        guard err == .success, let focused else { return 0 }
        return UInt64(CFHash(focused))
    }

    private static func fnvMix(_ hash: UInt64, _ value: UInt64) -> UInt64 {
        (hash ^ value) &* 1_099_511_628_211
    }

    private static func fnvString(_ hash: UInt64, _ s: String?) -> UInt64 {
        guard let s else { return fnvMix(hash, 0xFF) }
        var h = hash
        for b in s.utf8 {
            h = (h ^ UInt64(b)) &* 1_099_511_628_211
        }
        return fnvMix(h, 0xFE)
    }

    private static func computeNodeHash(
        role: String,
        subrole: String?,
        identifier: String?,
        title: String?,
        value: String?,
        enabled: Bool,
        focused: Bool,
        frame: [Double]
    ) -> UInt64 {
        var h: UInt64 = 14_695_981_039_346_656_037
        h = fnvString(h, role)
        h = fnvString(h, subrole)
        h = fnvString(h, identifier)
        h = fnvString(h, title)
        h = fnvString(h, value)
        h = fnvMix(h, enabled ? 1 : 0)
        h = fnvMix(h, focused ? 1 : 0)
        for v in frame {
            h = fnvMix(h, UInt64(bitPattern: Int64(v.rounded())))
        }
        return h
    }
}
