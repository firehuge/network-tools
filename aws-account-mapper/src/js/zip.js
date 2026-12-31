// Minimal pure-JS ZIP reader supporting STORE (0) and DEFLATE (8 via DecompressionStream)
(function (root) {
  async function inflateRaw(bytes) {
    if (typeof DecompressionStream === "undefined") {
      throw new Error("This browser does not support DecompressionStream for compressed ZIP entries.");
    }
    const ds = new DecompressionStream("deflate-raw");
    const writer = ds.writable.getWriter();
    writer.write(bytes);
    writer.close();
    const reader = ds.readable.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      out.set(c, offset);
      offset += c.byteLength;
    }
    return out;
  }

  async function unzipJsonFiles(arrayBuffer) {
    const view = new DataView(arrayBuffer);
    const u8 = new Uint8Array(arrayBuffer);
    // Find End of Central Directory (0x06054b50)
    let eocd = -1;
    for (let i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) {
      if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error("Not a valid ZIP archive.");
    const entryCount = view.getUint16(eocd + 10, true);
    let cdOffset = view.getUint32(eocd + 16, true);
    const dec = new TextDecoder("utf-8");
    const files = [];

    for (let idx = 0; idx < entryCount; idx++) {
      if (view.getUint32(cdOffset, true) !== 0x02014b50) break;
      const method = view.getUint16(cdOffset + 10, true);
      const compSize = view.getUint32(cdOffset + 20, true);
      const nameLen = view.getUint16(cdOffset + 28, true);
      const extraLen = view.getUint16(cdOffset + 30, true);
      const commentLen = view.getUint16(cdOffset + 32, true);
      const localHdr = view.getUint32(cdOffset + 42, true);
      const name = dec.decode(u8.subarray(cdOffset + 46, cdOffset + 46 + nameLen));
      cdOffset += 46 + nameLen + extraLen + commentLen;

      if (!name.toLowerCase().endsWith(".json") || name.includes("__MACOSX/")) continue;
      if (view.getUint32(localHdr, true) !== 0x04034b50) continue;
      const lNameLen = view.getUint16(localHdr + 26, true);
      const lExtraLen = view.getUint16(localHdr + 28, true);
      const dataStart = localHdr + 30 + lNameLen + lExtraLen;
      const compBytes = u8.subarray(dataStart, dataStart + compSize);
      let rawBytes;
      if (method === 0) rawBytes = compBytes;
      else if (method === 8) rawBytes = await inflateRaw(compBytes);
      else continue;
      files.push({ name, text: dec.decode(rawBytes) });
    }
    return files;
  }

  async function unzipEntries(arrayBuffer, keep) {
    const view = new DataView(arrayBuffer);
    const u8 = new Uint8Array(arrayBuffer);
    let eocd = -1;
    for (let i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) {
      if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error("Not a valid ZIP archive.");
    const entryCount = view.getUint16(eocd + 10, true);
    let cdOffset = view.getUint32(eocd + 16, true);
    const dec = new TextDecoder("utf-8");
    const files = [];
    for (let idx = 0; idx < entryCount; idx++) {
      if (view.getUint32(cdOffset, true) !== 0x02014b50) break;
      const method = view.getUint16(cdOffset + 10, true);
      const compSize = view.getUint32(cdOffset + 20, true);
      const nameLen = view.getUint16(cdOffset + 28, true);
      const extraLen = view.getUint16(cdOffset + 30, true);
      const commentLen = view.getUint16(cdOffset + 32, true);
      const localHdr = view.getUint32(cdOffset + 42, true);
      const name = dec.decode(u8.subarray(cdOffset + 46, cdOffset + 46 + nameLen));
      cdOffset += 46 + nameLen + extraLen + commentLen;
      if (!keep(name) || name.includes("__MACOSX/")) continue;
      if (view.getUint32(localHdr, true) !== 0x04034b50) continue;
      const dataStart = localHdr + 30 + view.getUint16(localHdr + 26, true) + view.getUint16(localHdr + 28, true);
      const compBytes = u8.subarray(dataStart, dataStart + compSize);
      let rawBytes;
      if (method === 0) rawBytes = compBytes;
      else if (method === 8) rawBytes = await inflateRaw(compBytes);
      else continue;
      files.push({ name, text: dec.decode(rawBytes) });
    }
    return files;
  }

  root.MapperZip = { unzipJsonFiles, unzipEntries };
})(window);
