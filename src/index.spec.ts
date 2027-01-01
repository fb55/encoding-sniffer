import { createReadStream, promises as fs, readdirSync } from "node:fs";
import path from "node:path";
import type { Readable } from "node:stream";
import { setTimeout } from "node:timers/promises";

import { describe, expect, it } from "vitest";

import { decodeBuffer, DecodeStream } from "./index.js";

async function getStream(stream: Readable): Promise<string> {
    let data = "";
    for await (const chunk of stream) {
        expect(chunk).toBeTypeOf("string");
        data += chunk;
    }
    return data;
}

describe("DecodeStream", () => {
    it("should decode a UTF-8 string", async () => {
        const stream = new DecodeStream();
        stream.end(Buffer.from("Hello, world!"));
        await expect(getStream(stream)).resolves.toBe("Hello, world!");
    });

    describe("Fixtures", () => {
        const fixtureFiles = readdirSync(
            path.join(import.meta.dirname, "__fixtures__"),
        ).filter((file) => file.endsWith(".html"));

        it.each(fixtureFiles)("should decode %s", async (file) => {
            const stream = new DecodeStream();
            createReadStream(
                path.join(import.meta.dirname, "__fixtures__", file),
            ).pipe(stream);
            await expect(getStream(stream)).resolves.toMatchSnapshot();
        });
    });

    it.each([
        ["a declaration", "<meta charset=utf-8>", {}],
        ["three bytes", "<p>", { transportLayerEncodingLabel: "utf-8" }],
        [
            "1024 bytes of XML",
            "<?xml version='1.0' encoding='utf-8'?>".padEnd(1024),
            {},
        ],
    ])("should not hold input after %s", (_, start, options) => {
        const stream = new DecodeStream(options);
        stream.write(Buffer.from(start.slice(0, -1)));
        expect(stream.read()).toBeNull();
        stream.write(Buffer.from(start.slice(-1)));
        expect(stream.read()).toBe(start);
    });

    it.each([3, 8])(
        "should only accept a byte order mark at the start, with %i bytes in the first chunk",
        async (split) => {
            const text = "ïï»¿ï»¿c";
            const input = Buffer.from(text, "latin1");
            const options = { userEncoding: "windows-1252" };
            const stream = new DecodeStream(options);
            stream.write(input.subarray(0, split));
            stream.end(input.subarray(split));
            await expect(getStream(stream)).resolves.toBe(text);
            expect(decodeBuffer(input, options)).toBe(text);
        },
    );

    it("should decode a file one byte at a time", async () => {
        const file = await fs.readFile(
            path.join(import.meta.dirname, "__fixtures__", "utf-16be-bom.html"),
        );
        const stream = new DecodeStream();
        const collector = getStream(stream);
        for (let index = 0; index < file.length; index++) {
            // Wait for a bit to allow the stream to process the data.
            // oxlint-disable-next-line no-await-in-loop -- Each byte is written on its own turn.
            await setTimeout(0);
            stream.write(file.subarray(index, index + 1));
        }
        stream.end();
        await expect(collector).resolves.toMatchSnapshot();
    });
});
