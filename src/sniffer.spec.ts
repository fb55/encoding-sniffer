import { describe, expect, it } from "vitest";

import { getEncoding, ResultType, Sniffer, STRINGS } from "./sniffer.js";

const XML_ENCODING = "<?xml encoding='utf-16'>";
const META_CONTENT =
    "<meta http-equiv='content-type' content=charset=iso-8859-2>";

const META_CHARSET = "<meta charset=iso-8859-2>";

describe("Sniffer", () => {
    it("should recognize XML", () => {
        const sniffer = new Sniffer();
        sniffer.write(Buffer.from(XML_ENCODING));
        expect(sniffer.encoding).toBe("UTF-8");
        expect(sniffer.resultType).toBe(ResultType.XML_ENCODING);
    });

    it("should recognize HTML meta tag charset, lower", () => {
        const sniffer = new Sniffer();
        sniffer.write(Buffer.from(META_CHARSET));
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should recognize another charset after resetting the result type", () => {
        const sniffer = new Sniffer();
        sniffer.write(Buffer.from("<meta charset=utf-8>"));
        sniffer.resultType = ResultType.DEFAULT;
        sniffer.write(Buffer.from(META_CHARSET));
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it.each([
        ["an unknown charset", "<meta charset=bogus>"],
        [
            "an unknown charset and another attribute",
            "<meta charset=bogus><p class=utf-8>",
        ],
        ["an attribute that starts with charset", "<meta charsets=utf-8>"],
    ])("should keep looking after %s", (_, html) => {
        const buffer = Buffer.from(html + META_CHARSET);
        expect(getEncoding(buffer)).toBe("ISO-8859-2");
    });

    it("should let a meta charset override an XML declaration", () => {
        const buffer = Buffer.from(`${XML_ENCODING}${META_CHARSET}`);
        expect(getEncoding(buffer)).toBe("ISO-8859-2");
    });

    it.each([
        ["a byte order mark", "\u{FEFF}"],
        ["a meta charset", "<meta charset=utf-8>"],
    ])("should stop reading the buffer after %s", (_, prefix) => {
        const bytes = Buffer.from(`${prefix}${"<p>Tea</p>".repeat(100)}`);
        let reads = 0;
        // oxlint-disable vitest/no-conditional-in-test -- The proxy counts index reads and passes everything through.
        const buffer = new Proxy(bytes, {
            get(target, key): unknown {
                if (
                    typeof key === "string" &&
                    Number.isSafeInteger(Number(key))
                ) {
                    reads++;
                }
                const value: unknown = Reflect.get(target, key);
                return typeof value === "function" ? value.bind(target) : value;
            },
        });
        // oxlint-enable vitest/no-conditional-in-test
        expect(getEncoding(buffer)).toBe("UTF-8");
        expect(reads).toBe(Buffer.byteLength(prefix));
    });

    it("should recognize HTML meta tag charset, upper", () => {
        const sniffer = new Sniffer();
        sniffer.write(Buffer.from(META_CHARSET.toUpperCase()));
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should recognize HTML meta tag charset, quoted", () => {
        const sniffer = new Sniffer();
        sniffer.write(Buffer.from("<Meta Charset  =  ' ISO-8859-2 '>"));
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should recognize HTML meta tag http-equiv, lower", () => {
        const sniffer = new Sniffer();
        sniffer.write(Buffer.from(META_CONTENT));
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should recognize HTML meta tag http-equiv, upper", () => {
        const sniffer = new Sniffer();
        sniffer.write(Buffer.from(META_CONTENT.toUpperCase()));
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should recognize HTML meta tag http-equiv, byte-by-byte", () => {
        const sniffer = new Sniffer();
        for (const c of META_CONTENT) sniffer.write(Buffer.from(c));
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should not recognize HTML meta tag http-equiv, if not within 1024 bytes", () => {
        const sniffer = new Sniffer();
        sniffer.write(
            Buffer.from("a".repeat(1010) + META_CONTENT.toUpperCase()),
        );
        expect(sniffer.encoding).toBe("windows-1252");
        expect(sniffer.resultType).toBe(ResultType.DEFAULT);
    });

    it("should sniff up to maxBytes when text and a tag arrive in separate writes", () => {
        const sniffer = new Sniffer({ maxBytes: 3 + META_CHARSET.length });
        sniffer.write(Buffer.from("abc"));
        sniffer.write(Buffer.from(META_CHARSET));
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should recognize HTML meta tag http-equiv, with additional content", () => {
        const sniffer = new Sniffer();
        sniffer.write(
            Buffer.from(`${XML_ENCODING}<foo></foo> <bar baz><! ><!-- 
            foo --><mEtA foo=bar boo="hoo" content ="charsetsomethingcchArset  
            =\t'  windows-1254';other" http-EQUIV = contenT-tYpe>${META_CONTENT}`),
        );
        expect(sniffer.encoding).toBe("windows-1254");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should recognize HTML meta tag http-equiv, quoted attrib unquoted value", () => {
        const sniffer = new Sniffer();
        sniffer.write(
            Buffer.from(
                "<!---><meta http-equiv='content-type' content='CHARSET=x-user-defined'>",
            ),
        );
        expect(sniffer.encoding).toBe("windows-1252");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should recognize HTML meta tag http-equiv, unquoted attrib quoted value", () => {
        const sniffer = new Sniffer();
        sniffer.write(
            Buffer.from(
                "<!--><meta http-equiv='content-type' content=CHARSET='UTF-16BE'>",
            ),
        );
        expect(sniffer.encoding).toBe("UTF-8");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should ignore duplicate meta content attributes", () => {
        const sniffer = new Sniffer();
        sniffer.write(
            Buffer.from(
                "<meta content=CHARSET='iso-8859-2' content=charset=UTF-16LE http-equiv='content-type'>",
            ),
        );
        expect(sniffer.encoding).toBe("ISO-8859-2");
        expect(sniffer.resultType).toBe(ResultType.META_TAG);
    });

    it("should support XML UTF-16LE prefixes", () => {
        const sniffer = new Sniffer();
        sniffer.write(STRINGS.UTF16LE_XML_PREFIX);
        expect(sniffer.encoding).toBe("UTF-16LE");
        expect(sniffer.resultType).toBe(ResultType.XML_PREFIX);
    });

    it("should support XML UTF-16BE prefixes", () => {
        const sniffer = new Sniffer();
        sniffer.write(STRINGS.UTF16BE_XML_PREFIX);
        expect(sniffer.encoding).toBe("UTF-16BE");
        expect(sniffer.resultType).toBe(ResultType.XML_PREFIX);
    });

    it("should support UTF-8 BOMs", () => {
        const sniffer = new Sniffer();
        sniffer.write(STRINGS.UTF8_BOM);
        expect(sniffer.encoding).toBe("UTF-8");
        expect(sniffer.resultType).toBe(ResultType.BOM);
    });

    it("should support UTF-16LE BOMs", () => {
        const sniffer = new Sniffer();
        sniffer.write(STRINGS.UTF16LE_BOM);
        expect(sniffer.encoding).toBe("UTF-16LE");
        expect(sniffer.resultType).toBe(ResultType.BOM);
    });

    it("should support UTF-16BE BOMs", () => {
        const sniffer = new Sniffer();
        sniffer.write(STRINGS.UTF16BE_BOM);
        expect(sniffer.encoding).toBe("UTF-16BE");
        expect(sniffer.resultType).toBe(ResultType.BOM);
    });
});
