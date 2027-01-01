import { createReadStream, promises as fs, readdirSync } from "node:fs";
import path from "node:path";
import type { Readable } from "node:stream";
import { setTimeout } from "node:timers/promises";

import { describe, expect, it } from "vitest";

import { DecodeStream } from "./index.js";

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
        // oxlint-disable-next-line node/no-sync -- The tests are registered while the file loads.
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
