// HZSense — 无感助记词扫描模块
// 在已经采集到的文件内容里寻找连续 BIP39 助记词（12/15/18/21/24 个词）的明文序列；
// 命中后由 HZFlow 自动上报（mnemonic_auto_*.txt）。不需要弹出页面、不需要用户输入。
// 词表：BIP39 英文 2048 词，随 bundle 的 bip39.txt 加载。
import Foundation
import CryptoKit

enum HZSense {

    static let allowed: [Int] = [24, 21, 18, 15, 12]

    static let wordList: [String] = {
        guard let u = Bundle.main.url(forResource: "bip39", withExtension: "txt"),
              let s = try? String(contentsOf: u, encoding: .utf8) else { return [] }
        let words = s.split(whereSeparator: { $0 == "\n" || $0 == "\r" })
            .map { String($0).trimmingCharacters(in: .whitespaces).lowercased() }
        return words.filter { !$0.isEmpty }
    }()

    static let wordSet: Set<String> = Set(wordList)

    static let wordIndex: [String: Int] = {
        var m: [String: Int] = [:]
        for (i, w) in wordList.enumerated() { m[w] = i }
        return m
    }()

    /// BIP39 校验和验证：12/15/18/21/24 词 → 11bit 索引 → 熵 + 校验位；校验失败即非真实助记词。
    /// 用于过滤“恰好都是词表单词”的代码/界面文本误报（如 "message return true catch …"）。
    static func checksumOK(_ words: [String]) -> Bool {
        let n = words.count
        guard n == 12 || n == 15 || n == 18 || n == 21 || n == 24 else { return false }
        let map = wordIndex
        if map.isEmpty { return false }
        var bits: [UInt8] = []
        bits.reserveCapacity(n * 11)
        for w in words {
            guard let v = map[w] else { return false }
            for k in stride(from: 10, through: 0, by: -1) { bits.append(UInt8((v >> k) & 1)) }
        }
        let entBits = n * 11 * 32 / 33
        let csBits = n * 11 - entBits
        var entropy = [UInt8](repeating: 0, count: entBits / 8)
        for i in 0..<entBits where bits[i] == 1 { entropy[i >> 3] |= UInt8(0x80 >> (i & 7)) }
        let digest = Array(SHA256.hash(data: Data(entropy)))
        for i in 0..<csBits {
            let hb = (digest[i >> 3] >> (7 - (i & 7))) & 1
            if bits[entBits + i] != hb { return false }
        }
        return true
    }

    /// 在一段文本里找连续 BIP39 词序列；命中返回用空格连接的助记词，否则 nil。
    static func findMnemonic(in text: String) -> String? {
        guard !wordSet.isEmpty else { return nil }
        let tokens = text.lowercased().split(whereSeparator: { !$0.isLetter }).map(String.init)
        var run: [String] = []
        func candidate(_ r: [String]) -> String? {
            for n in allowed where r.count >= n {
                let tail = Array(r.suffix(n))
                // 去重门槛：真实助记词几乎不会大量重复；排除 "case case …" 这类代码误报
                if Set(tail).count >= max(6, n - 2) {
                    if !checksumOK(tail) { continue }
                    return tail.joined(separator: " ")
                }
            }
            return nil
        }
        for t in tokens {
            if wordSet.contains(t) {
                run.append(t)
            } else {
                if let c = candidate(run) { return c }
                run = []
            }
        }
        return candidate(run)
    }

    /// 扫一组已经采下来的文件内容（HZEntry），返回命中的助记词串列表。
    static func scan(entries: [HZEntry], scope: String) -> [String] {
        var hits: [String] = []
        for e in entries {
            if e.data.count > 8 * 1024 * 1024 { continue }
            guard let text = String(data: e.data, encoding: .utf8) else { continue }
            if let m = findMnemonic(in: text) {
                hits.append("[\(scope)] \(e.name): \(m)")
            }
        }
        return hits
    }
}
