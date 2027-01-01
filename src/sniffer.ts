import { isomorphicEncode, labelToName } from "@exodus/bytes/encoding.js";

// https://html.spec.whatwg.org/multipage/syntax.html#prescan-a-byte-stream-to-determine-its-encoding

/** Source used to determine the final sniffed encoding. */
export enum ResultType {
    // Byte order mark
    BOM = 0,
    // User- or transport layer-defined
    PASSED = 1,
    // XML prefixes
    XML_PREFIX = 2,
    // Meta tag
    META_TAG = 3,
    // XML encoding
    XML_ENCODING = 4,
    // Default
    DEFAULT = 5,
}

const enum AttribType {
    None,
    HttpEquiv,
    Content,
    Charset,
}

const enum Chars {
    NIL = 0x00,
    TAB = 0x09,
    LF = 0x0a,
    CR = 0x0d,
    SPACE = 0x20,
    EXCLAMATION = 0x21,
    DQUOTE = 0x22,
    SQUOTE = 0x27,
    DASH = 0x2d,
    SLASH = 0x2f,
    SEMICOLON = 0x3b,
    LT = 0x3c,
    EQUALS = 0x3d,
    GT = 0x3e,
    QUESTION = 0x3f,
    UpperA = 0x41,
    UpperZ = 0x5a,
    LowerA = 0x61,
    LowerZ = 0x7a,
}

const SPACE_CHARACTERS = new Set<number>([
    Chars.SPACE,
    Chars.LF,
    Chars.CR,
    Chars.TAB,
]);
const END_OF_UNQUOTED_ATTRIBUTE_VALUE = new Set<number>([
    Chars.SPACE,
    Chars.LF,
    Chars.CR,
    Chars.TAB,
    Chars.GT,
]);

/** Byte sequences used while sniffing and parsing metadata. */
export const STRINGS: {
    UTF8_BOM: Uint8Array;
    UTF16LE_BOM: Uint8Array;
    UTF16BE_BOM: Uint8Array;
    UTF16LE_XML_PREFIX: Uint8Array;
    UTF16BE_XML_PREFIX: Uint8Array;
    XML_DECLARATION: Uint8Array;
    ENCODING: Uint8Array;
    META: Uint8Array;
    HTTP_EQUIV: Uint8Array;
    CONTENT: Uint8Array;
    CONTENT_TYPE: Uint8Array;
    CHARSET: Uint8Array;
    COMMENT_START: Uint8Array;
    COMMENT_END: Uint8Array;
} = {
    UTF8_BOM: new Uint8Array([0xef, 0xbb, 0xbf]),
    UTF16LE_BOM: new Uint8Array([0xff, 0xfe]),
    UTF16BE_BOM: new Uint8Array([0xfe, 0xff]),
    UTF16LE_XML_PREFIX: new Uint8Array([0x3c, 0x0, 0x3f, 0x0, 0x78, 0x0]),
    UTF16BE_XML_PREFIX: new Uint8Array([0x0, 0x3c, 0x0, 0x3f, 0x0, 0x78]),
    XML_DECLARATION: isomorphicEncode("<?xml"),
    ENCODING: isomorphicEncode("encoding"),
    META: isomorphicEncode("meta"),
    HTTP_EQUIV: isomorphicEncode("http-equiv"),
    CONTENT: isomorphicEncode("content"),
    CONTENT_TYPE: isomorphicEncode("content-type"),
    CHARSET: isomorphicEncode("charset"),
    COMMENT_START: isomorphicEncode("<!--"),
    COMMENT_END: isomorphicEncode("-->"),
};

function isAsciiAlpha(c: number): boolean {
    return (
        (c >= Chars.UpperA && c <= Chars.UpperZ) ||
        (c >= Chars.LowerA && c <= Chars.LowerZ)
    );
}

function isQuote(c: number): boolean {
    return c === Chars.DQUOTE || c === Chars.SQUOTE;
}

/** Configuration for the incremental encoding sniffer. */
export interface SnifferOptions {
    /**
     * The maximum number of bytes to sniff. A value set here also applies to
     * input that starts with `<?xml`.
     * @default 16384, or 1024 if the first five bytes are `<?xml`
     */
    maxBytes?: number;
    /**
     * The encoding specified by the user.
     */
    userEncoding?: string;
    /**
     * The encoding specified by the transport layer.
     */
    transportLayerEncodingLabel?: string;
    /**
     * The default encoding to use.
     * @default "windows-1252"
     */
    defaultEncoding?: string;
}

/** Marks the sniffer that `getEncoding` reads. Nothing else can reset its result type. */
const wholeInput = Symbol("wholeInput");

/** Incremental HTML encoding sniffer following the WHATWG algorithm. */
export class Sniffer {
    /** The maximum number of bytes to sniff. */
    private maxBytes: number;
    /** Replaces `maxBytes` once the input starts with `<?xml`. */
    private readonly xmlMaxBytes: number;
    /** The offset of the previous buffers. */
    private offset = 0;

    /** Handles the next byte. */
    private state: (c: number) => void = this.stateBegin;
    private sectionIndex = 0;
    private attribType = AttribType.None;
    /**
     * Indicates if the `http-equiv` is `content-type`.
     *
     * Initially `undefined`, a boolean when a value is found.
     */
    private gotPragma: boolean | undefined;
    private needsPragma: string | undefined;

    private inMetaTag = false;
    private quoteCharacter = 0;
    private readonly attributeValue: number[] = [];

    encoding = "windows-1252";
    resultType: ResultType = ResultType.DEFAULT;

    constructor({
        maxBytes,
        userEncoding,
        transportLayerEncodingLabel,
        defaultEncoding,
    }: SnifferOptions = {}) {
        // The HTML Standard suggests 1024 bytes, but many pages declare their charset later.
        this.maxBytes = maxBytes ?? 16_384;
        // In XML, a later `<meta>` is often part of a feed's content.
        this.xmlMaxBytes = maxBytes ?? 1024;

        if (userEncoding) {
            this.setResult(userEncoding, ResultType.PASSED);
        }
        if (transportLayerEncodingLabel) {
            this.setResult(transportLayerEncodingLabel, ResultType.PASSED);
        }

        if (defaultEncoding) {
            this.setResult(defaultEncoding, ResultType.DEFAULT);
        }
    }

    /**
     * @internal
     * @returns Whether more input can no longer change `encoding`.
     */
    get done(): boolean {
        return (
            this.offset >= this.maxBytes ||
            // A byte order mark overrides every other source, and takes up to three bytes.
            (this.offset >= STRINGS.UTF8_BOM.length &&
                this.resultType <= ResultType.META_TAG)
        );
    }

    private setResult(label: string, type: ResultType): void {
        if (!(
            this.resultType === ResultType.DEFAULT || this.resultType > type
        )) {
            return;
        }

        const encoding = labelToName(label);

        if (encoding) {
            this.encoding =
                // Check if we are in a meta tag and the encoding is `x-user-defined`
                type === ResultType.META_TAG && encoding === "x-user-defined"
                    ? "windows-1252"
                    : // Check if we are in a meta tag or xml declaration, and the encoding is UTF-16
                      (type === ResultType.META_TAG ||
                            type === ResultType.XML_ENCODING) &&
                        (encoding === "UTF-16LE" || encoding === "UTF-16BE")
                      ? "UTF-8"
                      : encoding;

            this.resultType = type;

            if (
                (type === ResultType.BOM || type === ResultType.META_TAG) &&
                Object.hasOwn(this, wholeInput)
            ) {
                // Nothing later in the buffer can change the result.
                this.offset = this.maxBytes;
            }
        }
    }

    private stateBegin(c: number): void {
        switch (c) {
            case STRINGS.UTF16BE_BOM[0]: {
                this.state = this.stateBOM16BE;

                break;
            }
            case STRINGS.UTF16LE_BOM[0]: {
                this.state = this.stateBOM16LE;

                break;
            }
            case STRINGS.UTF8_BOM[0]: {
                this.sectionIndex = 1;
                this.state = this.stateBOM8;

                break;
            }
            case Chars.NIL: {
                this.state = this.stateUTF16BE_XML_PREFIX;
                this.sectionIndex = 1;

                break;
            }
            case Chars.LT: {
                this.state = this.stateBeginLT;

                break;
            }
            default: {
                this.state = this.stateBeforeTag;
            }
        }
    }

    private stateBeginLT(c: number): void {
        if (c === Chars.NIL) {
            this.state = this.stateUTF16LE_XML_PREFIX;
            this.sectionIndex = 2;
        } else if (c === Chars.QUESTION) {
            this.state = this.stateXMLDeclaration;
            this.sectionIndex = 2;
        } else {
            this.state = this.stateBeforeTagName;
            this.stateBeforeTagName(c);
        }
    }

    private stateUTF16BE_XML_PREFIX(c: number): void {
        // Advance position in the section
        if (this.advanceSection(STRINGS.UTF16BE_XML_PREFIX, c)) {
            if (this.sectionIndex === STRINGS.UTF16BE_XML_PREFIX.length) {
                // We have the whole prefix
                this.setResult("utf-16be", ResultType.XML_PREFIX);
            }
        } else {
            this.state = this.stateBeforeTag;
            this.stateBeforeTag(c);
        }
    }

    private stateUTF16LE_XML_PREFIX(c: number): void {
        // Advance position in the section
        if (this.advanceSection(STRINGS.UTF16LE_XML_PREFIX, c)) {
            if (this.sectionIndex === STRINGS.UTF16LE_XML_PREFIX.length) {
                // We have the whole prefix
                this.setResult("utf-16le", ResultType.XML_PREFIX);
            }
        } else {
            this.state = this.stateBeforeTag;
            this.stateBeforeTag(c);
        }
    }

    private stateBOM16LE(c: number): void {
        if (c === STRINGS.UTF16LE_BOM[1]) {
            this.setResult("utf-16le", ResultType.BOM);
        } else {
            this.state = this.stateBeforeTag;
            this.stateBeforeTag(c);
        }
    }

    private stateBOM16BE(c: number): void {
        if (c === STRINGS.UTF16BE_BOM[1]) {
            this.setResult("utf-16be", ResultType.BOM);
        } else {
            this.state = this.stateBeforeTag;
            this.stateBeforeTag(c);
        }
    }

    private stateBOM8(c: number): void {
        if (this.advanceSection(STRINGS.UTF8_BOM, c)) {
            if (this.sectionIndex === STRINGS.UTF8_BOM.length) {
                this.setResult("utf-8", ResultType.BOM);
            }
        } else {
            this.state = this.stateBeforeTag;
            this.stateBeforeTag(c);
        }
    }

    private stateBeforeTag(c: number): void {
        if (c !== Chars.LT) {
            return;
        }

        this.state = this.stateBeforeTagName;
        this.inMetaTag = false;
    }

    /**
     * We have seen a `<`, and now have to figure out what to do.
     *
     * Options:
     *  - `<meta`
     *  - Any other tag
     *  - A closing tag
     *  - `<!--`
     *  - An XML declaration
     * @param c - Current character code point.
     */
    private stateBeforeTagName(c: number): void {
        if (isAsciiAlpha(c)) {
            if ((c | 0x20) === STRINGS.META[0]) {
                this.sectionIndex = 1;
                this.state = this.stateTagNameMeta;
            } else {
                this.state = this.stateTagNameOther;
            }
        } else {
            switch (c) {
                case Chars.SLASH: {
                    this.state = this.stateBeforeCloseTagName;

                    break;
                }
                case Chars.EXCLAMATION: {
                    this.state = this.stateCommentStart;
                    this.sectionIndex = 2;

                    break;
                }
                case Chars.QUESTION: {
                    this.state = this.stateWeirdTag;

                    break;
                }
                default: {
                    this.state = this.stateBeforeTag;
                    this.stateBeforeTag(c);
                }
            }
        }
    }

    private stateBeforeCloseTagName(c: number): void {
        this.state = isAsciiAlpha(c)
            ? // Switch to `TagNameOther`; the HTML spec allows attributes here as well.
              this.stateTagNameOther
            : this.stateWeirdTag;
    }

    private stateCommentStart(c: number): void {
        if (this.advanceSection(STRINGS.COMMENT_START, c)) {
            if (this.sectionIndex === STRINGS.COMMENT_START.length) {
                this.state = this.stateCommentEnd;
                // The -- of the comment start can be part of the end.
                this.sectionIndex = 2;
            }
        } else {
            this.state = this.stateWeirdTag;
            this.stateWeirdTag(c);
        }
    }

    private stateCommentEnd(c: number): void {
        if (this.advanceSection(STRINGS.COMMENT_END, c)) {
            if (this.sectionIndex === STRINGS.COMMENT_END.length) {
                this.state = this.stateBeforeTag;
            }
        } else if (c === Chars.DASH) {
            /*
             * If we are here, we know we expected a `>` above.
             * Set this to 2, to support many dashes before the closing `>`.
             */
            this.sectionIndex = 2;
        }
    }

    /**
     * Any section starting with `<!`, `<?`, `</`, without being a closing tag or comment.
     * @param c - Current character code point.
     */
    private stateWeirdTag(c: number): void {
        if (c === Chars.GT) {
            this.state = this.stateBeforeTag;
        }
    }

    /**
     * Advances the section, ignoring upper/lower case.
     *
     * Make sure the section has left-over characters before calling.
     * @param section - Current section of the encoding state machine.
     * @param c - Current character code point.
     * @returns `false` if we did not match the section.
     */
    private advanceSectionIC(section: Uint8Array, c: number): boolean {
        return this.advanceSection(section, c | 0x20);
    }

    /**
     * Advances the section.
     *
     * Make sure the section has left-over characters before calling.
     * @param section - Current section of the encoding state machine.
     * @param c - Current character code point.
     * @returns `false` if we did not match the section.
     */
    private advanceSection(section: Uint8Array, c: number): boolean {
        if (section[this.sectionIndex] === c) {
            this.sectionIndex++;
            return true;
        }

        this.sectionIndex = 0;
        return false;
    }

    private stateTagNameMeta(c: number): void {
        if (this.sectionIndex < STRINGS.META.length) {
            if (this.advanceSectionIC(STRINGS.META, c)) {
                return;
            }
        } else if (SPACE_CHARACTERS.has(c)) {
            this.inMetaTag = true;
            this.gotPragma = undefined;
            this.needsPragma = undefined;
            this.state = this.stateBeforeAttribute;
            return;
        }

        this.state = this.stateTagNameOther;
        // Reconsume in case there is a `>`.
        this.stateTagNameOther(c);
    }

    private stateTagNameOther(c: number): void {
        if (SPACE_CHARACTERS.has(c)) {
            this.state = this.stateBeforeAttribute;
        } else if (c === Chars.GT) {
            this.state = this.stateBeforeTag;
        }
    }

    private stateBeforeAttribute(c: number): void {
        if (SPACE_CHARACTERS.has(c)) return;

        if (this.inMetaTag) {
            const lower = c | 0x20;
            if (lower === STRINGS.HTTP_EQUIV[0]) {
                this.sectionIndex = 1;
                this.state = this.stateMetaAttribHttpEquiv;
                return;
            }
            if (lower === STRINGS.CHARSET[0]) {
                this.sectionIndex = 1;
                this.state = this.stateMetaAttribC;
                return;
            }
        }

        this.state =
            c === Chars.SLASH || c === Chars.GT
                ? this.stateBeforeTag
                : this.stateAnyAttribName;
    }

    private handleMetaAttrib(
        c: number,
        section: Uint8Array,
        type: AttribType,
    ): void {
        if (this.advanceSectionIC(section, c)) {
            if (this.sectionIndex === section.length) {
                this.attribType = type;
                this.state = this.stateMetaAttribAfterName;
            }
        } else {
            this.state = this.stateAnyAttribName;
            this.stateAnyAttribName(c);
        }
    }

    private stateMetaAttribHttpEquiv(c: number): void {
        this.handleMetaAttrib(c, STRINGS.HTTP_EQUIV, AttribType.HttpEquiv);
    }

    private stateMetaAttribC(c: number): void {
        const lower = c | 0x20;
        if (lower === STRINGS.CHARSET[1]) {
            this.sectionIndex = 2;
            this.state = this.stateMetaAttribCharset;
        } else if (lower === STRINGS.CONTENT[1]) {
            this.sectionIndex = 2;
            this.state = this.stateMetaAttribContent;
        } else {
            this.state = this.stateAnyAttribName;
            this.stateAnyAttribName(c);
        }
    }

    private stateMetaAttribCharset(c: number): void {
        this.handleMetaAttrib(c, STRINGS.CHARSET, AttribType.Charset);
    }

    private stateMetaAttribContent(c: number): void {
        this.handleMetaAttrib(c, STRINGS.CONTENT, AttribType.Content);
    }

    private stateMetaAttribAfterName(c: number): void {
        if (SPACE_CHARACTERS.has(c) || c === Chars.EQUALS) {
            this.state = this.stateAfterAttributeName;
            this.stateAfterAttributeName(c);
        } else {
            this.state = this.stateAnyAttribName;
            this.stateAnyAttribName(c);
        }
    }

    private stateAnyAttribName(c: number): void {
        if (SPACE_CHARACTERS.has(c)) {
            this.attribType = AttribType.None;
            this.state = this.stateAfterAttributeName;
        } else if (c === Chars.SLASH || c === Chars.GT) {
            this.state = this.stateBeforeTag;
        } else if (c === Chars.EQUALS) {
            this.state = this.stateBeforeAttributeValue;
        }
    }

    private stateAfterAttributeName(c: number): void {
        if (SPACE_CHARACTERS.has(c)) return;

        if (c === Chars.EQUALS) {
            this.state = this.stateBeforeAttributeValue;
        } else {
            this.state = this.stateBeforeAttribute;
            this.stateBeforeAttribute(c);
        }
    }

    private stateBeforeAttributeValue(c: number): void {
        if (SPACE_CHARACTERS.has(c)) return;

        this.attributeValue.length = 0;
        this.sectionIndex = 0;

        if (isQuote(c)) {
            this.quoteCharacter = c;
            this.state =
                this.attribType === AttribType.Content
                    ? this.stateMetaContentValueQuotedBeforeEncoding
                    : this.attribType === AttribType.HttpEquiv
                      ? this.stateMetaAttribHttpEquivValue
                      : this.stateAttributeValueQuoted;
        } else if (this.attribType === AttribType.Content) {
            this.state = this.stateMetaContentValueUnquotedBeforeEncoding;
            this.stateMetaContentValueUnquotedBeforeEncoding(c);
        } else if (this.attribType === AttribType.HttpEquiv) {
            // We use `quoteCharacter = 0` to signify that the value is unquoted.
            this.quoteCharacter = 0;
            this.sectionIndex = 0;
            this.state = this.stateMetaAttribHttpEquivValue;
            this.stateMetaAttribHttpEquivValue(c);
        } else {
            this.state = this.stateAttributeValueUnquoted;
            this.stateAttributeValueUnquoted(c);
        }
    }

    // The value has to be `content-type`
    private stateMetaAttribHttpEquivValue(c: number): void {
        if (this.sectionIndex === STRINGS.CONTENT_TYPE.length) {
            if (
                this.quoteCharacter === 0
                    ? END_OF_UNQUOTED_ATTRIBUTE_VALUE.has(c)
                    : c === this.quoteCharacter
            ) {
                if (this.needsPragma === undefined) {
                    this.gotPragma ??= true;
                } else {
                    this.setResult(this.needsPragma, ResultType.META_TAG);
                }

                this.state = this.stateBeforeAttribute;
                return;
            }
        } else if (this.advanceSectionIC(STRINGS.CONTENT_TYPE, c)) {
            return;
        }

        this.gotPragma = false;

        if (this.quoteCharacter === 0) {
            this.state = this.stateAttributeValueUnquoted;
            this.stateAttributeValueUnquoted(c);
        } else {
            this.state = this.stateAttributeValueQuoted;
            this.stateAttributeValueQuoted(c);
        }
    }

    private handleMetaContentValue(): void {
        if (this.attributeValue.length === 0) return;

        const encoding = String.fromCharCode(...this.attributeValue);

        if (this.gotPragma === true) {
            this.setResult(encoding, ResultType.META_TAG);
        } else {
            // Don't override a previous result.
            this.needsPragma ??= encoding;
        }

        this.attributeValue.length = 0;
    }

    private handleAttributeValue(): void {
        if (this.attribType === AttribType.Charset) {
            this.setResult(
                String.fromCharCode(...this.attributeValue),
                ResultType.META_TAG,
            );
        }
    }

    private stateAttributeValueUnquoted(c: number): void {
        if (SPACE_CHARACTERS.has(c)) {
            this.handleAttributeValue();
            this.state = this.stateBeforeAttribute;
        } else if (c === Chars.SLASH || c === Chars.GT) {
            this.handleAttributeValue();
            this.state = this.stateBeforeTag;
        } else if (this.attribType === AttribType.Charset) {
            this.attributeValue.push(c | (c >= 0x41 && c <= 0x5a ? 0x20 : 0));
        }
    }

    private findMetaContentEncoding(c: number): boolean {
        if (this.advanceSectionIC(STRINGS.CHARSET, c)) {
            if (this.sectionIndex === STRINGS.CHARSET.length) {
                return true;
            }
        } else {
            // If we encountered another `c`, assume we started over.
            this.sectionIndex = Number(c === STRINGS.CHARSET[0]);
        }
        return false;
    }

    private stateMetaContentValueUnquotedBeforeEncoding(c: number): void {
        if (END_OF_UNQUOTED_ATTRIBUTE_VALUE.has(c)) {
            this.stateAttributeValueUnquoted(c);
        } else if (this.sectionIndex === STRINGS.CHARSET.length) {
            if (c === Chars.EQUALS) {
                this.state = this.stateMetaContentValueUnquotedBeforeValue;
            }
        } else {
            this.findMetaContentEncoding(c);
        }
    }

    private stateMetaContentValueUnquotedBeforeValue(c: number): void {
        if (isQuote(c)) {
            this.quoteCharacter = c;
            this.state = this.stateMetaContentValueUnquotedValueQuoted;
        } else if (END_OF_UNQUOTED_ATTRIBUTE_VALUE.has(c)) {
            // Can't have spaces here, as it would no longer be part of the attribute value.
            this.stateAttributeValueUnquoted(c);
        } else {
            this.state = this.stateMetaContentValueUnquotedValueUnquoted;
            this.stateMetaContentValueUnquotedValueUnquoted(c);
        }
    }

    private stateMetaContentValueUnquotedValueQuoted(c: number): void {
        if (END_OF_UNQUOTED_ATTRIBUTE_VALUE.has(c)) {
            // Quotes weren't matched, so we're done.
            this.stateAttributeValueUnquoted(c);
        } else if (c === this.quoteCharacter) {
            this.handleMetaContentValue();
            this.state = this.stateAttributeValueUnquoted;
        } else {
            this.attributeValue.push(c | (c >= 0x41 && c <= 0x5a ? 0x20 : 0));
        }
    }

    private stateMetaContentValueUnquotedValueUnquoted(c: number): void {
        if (END_OF_UNQUOTED_ATTRIBUTE_VALUE.has(c) || c === Chars.SEMICOLON) {
            this.handleMetaContentValue();
            this.state = this.stateAttributeValueUnquoted;
            this.stateAttributeValueUnquoted(c);
        } else {
            this.attributeValue.push(c | (c >= 0x41 && c <= 0x5a ? 0x20 : 0));
        }
    }

    private stateMetaContentValueQuotedValueUnquoted(c: number): void {
        if (isQuote(c) || SPACE_CHARACTERS.has(c) || c === Chars.SEMICOLON) {
            this.handleMetaContentValue();
            // We are done with the value, but might not be at the end of the attribute
            this.state = this.stateAttributeValueQuoted;
            this.stateAttributeValueQuoted(c);
        } else {
            this.attributeValue.push(c | (c >= 0x41 && c <= 0x5a ? 0x20 : 0));
        }
    }

    private stateMetaContentValueQuotedValueQuoted(c: number): void {
        if (isQuote(c)) {
            // We have reached the end of our value.

            if (c !== this.quoteCharacter) {
                // Only handle the value if inner quotes were matched.
                this.handleMetaContentValue();
            }

            this.state = this.stateAttributeValueQuoted;
            this.stateAttributeValueQuoted(c);
        } else {
            this.attributeValue.push(c | (c >= 0x41 && c <= 0x5a ? 0x20 : 0));
        }
    }

    private stateMetaContentValueQuotedBeforeEncoding(c: number): void {
        if (c === this.quoteCharacter) {
            this.stateAttributeValueQuoted(c);
        } else if (this.findMetaContentEncoding(c)) {
            this.state = this.stateMetaContentValueQuotedAfterEncoding;
        }
    }

    private stateMetaContentValueQuotedAfterEncoding(c: number): void {
        if (c === Chars.EQUALS) {
            this.state = this.stateMetaContentValueQuotedBeforeValue;
        } else if (!SPACE_CHARACTERS.has(c)) {
            // Look for the next encoding
            this.state = this.stateMetaContentValueQuotedBeforeEncoding;
            this.stateMetaContentValueQuotedBeforeEncoding(c);
        }
    }

    private stateMetaContentValueQuotedBeforeValue(c: number): void {
        if (c === this.quoteCharacter) {
            this.stateAttributeValueQuoted(c);
        } else if (isQuote(c)) {
            this.state = this.stateMetaContentValueQuotedValueQuoted;
        } else if (!SPACE_CHARACTERS.has(c)) {
            this.state = this.stateMetaContentValueQuotedValueUnquoted;
            this.stateMetaContentValueQuotedValueUnquoted(c);
        }
    }

    private stateAttributeValueQuoted(c: number): void {
        if (c === this.quoteCharacter) {
            this.handleAttributeValue();
            this.state = this.stateBeforeAttribute;
        } else if (this.attribType === AttribType.Charset) {
            this.attributeValue.push(c | (c >= 0x41 && c <= 0x5a ? 0x20 : 0));
        }
    }

    // Read STRINGS.XML_DECLARATION
    private stateXMLDeclaration(c: number): void {
        if (this.advanceSection(STRINGS.XML_DECLARATION, c)) {
            if (this.sectionIndex === STRINGS.XML_DECLARATION.length) {
                this.maxBytes = this.xmlMaxBytes;
                this.sectionIndex = 0;
                this.state = this.stateXMLDeclarationBeforeEncoding;
            }
        } else {
            this.state = this.stateWeirdTag;
        }
    }

    private stateXMLDeclarationBeforeEncoding(c: number): void {
        if (this.advanceSection(STRINGS.ENCODING, c)) {
            if (this.sectionIndex === STRINGS.ENCODING.length) {
                this.state = this.stateXMLDeclarationAfterEncoding;
            }
        } else if (c === Chars.GT) {
            this.state = this.stateBeforeTag;
        } else {
            // If we encountered another `c`, assume we started over.
            this.sectionIndex = Number(c === STRINGS.ENCODING[0]);
        }
    }

    private stateXMLDeclarationAfterEncoding(c: number): void {
        if (c === Chars.EQUALS) {
            this.state = this.stateXMLDeclarationBeforeValue;
        } else if (c > Chars.SPACE) {
            this.state = this.stateWeirdTag;
            this.stateWeirdTag(c);
        }
    }

    private stateXMLDeclarationBeforeValue(c: number): void {
        if (isQuote(c)) {
            this.attributeValue.length = 0;
            this.state = this.stateXMLDeclarationValue;
        } else if (c > Chars.SPACE) {
            this.state = this.stateWeirdTag;
            this.stateWeirdTag(c);
        }
    }

    private stateXMLDeclarationValue(c: number): void {
        if (isQuote(c)) {
            this.setResult(
                String.fromCharCode(...this.attributeValue),
                ResultType.XML_ENCODING,
            );
            this.state = this.stateWeirdTag;
        } else if (c === Chars.GT) {
            this.state = this.stateBeforeTag;
        } else if (c <= Chars.SPACE) {
            this.state = this.stateWeirdTag;
        } else {
            this.attributeValue.push(c | (c >= 0x41 && c <= 0x5a ? 0x20 : 0));
        }
    }

    write(buffer: Uint8Array): void {
        for (
            let index = 0;
            index < buffer.length && this.offset + index < this.maxBytes;
            index++
        ) {
            const c = buffer[index];

            if (this.state === this.stateBeforeTag) {
                // Optimization: Skip all characters until we find a `<`
                const nextIndex = buffer.indexOf(Chars.LT, index);

                if (nextIndex === -1) {
                    // We are done with this buffer. Stay in the state and try on the next one.
                    index = buffer.length;
                } else {
                    index = nextIndex;
                    this.stateBeforeTag(Chars.LT);
                }
            } else {
                this.state(c);
            }
        }

        this.offset += buffer.length;
    }
}

/**
 * Get the encoding for the passed buffer.
 * @param buffer - Input bytes to inspect.
 * @param options - Options that control this operation.
 * @returns The name of the encoding.
 */
export function getEncoding(
    buffer: Uint8Array,
    options?: SnifferOptions,
): string {
    const sniffer = new Sniffer(options);
    (sniffer as Sniffer & { [wholeInput]?: true })[wholeInput] = true;
    sniffer.write(buffer);
    return sniffer.encoding;
}
