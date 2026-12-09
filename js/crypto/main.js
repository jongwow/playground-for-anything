const crypto = require("crypto");

function sha256InBinaryString(data) {
  const buffer = Buffer.from(
    crypto.createHash("sha256").update(data).digest("binary"),
    "binary"
  );
  const bits = [];
  for (let i = 0; i < buffer.length; i++) {
    const byte = buffer[i];
    for (let j = 0; j < 8; j++) {
      bits.push((byte >> j) & 1);
    }
  }
  const result = bits.join("");
  return result;
}
function divideBit(bitString) {
  const N = 64;
  const results = []; // N bits per line
  for (let i = 0; i < bitString.length; i += N) {
    results.push(bitString.slice(i, i + N));
  }
  return results;
  //   const result = results.join("\n");
  //   return result;
}

function pN() {
  console.log(
    "+─────────────────────────────────────────────────────────────────────────────────+"
  );
}
function p(label, value) {
  console.log(`│ ${label} │    ${value}    │`);
}
function p2(label, value) {
  const empty = " ".repeat(label.length);
  console.log(`│ ${empty} │    ${value}    │`);
}

function print(text, values) {
  pN();
  const label = `sha(${text})`;
  p(label, values[0]);
  p2(label, values[1]);
  p2(label, values[2]);
  p2(label, values[3]);
  pN();
}

// function bufferToBitArray(buffer) {
//   return result;
// }

// function arrayToString(array) {
//   const result = array.join("");
//   return result;
// }

// const aHash = crypto.createHash("sha256").update("a").digest("hex");
// console.log(aHash.length);
// const aBuffer = Buffer.from(aHash, "hex");
// const re = bufferToBitArray(aBuffer);
// console.log(re.length);
// const res = arrayToString(re);
// console.log(res.length);
// console.log(res);
// // console.log(re.length);
// // console.table([["a", a1, a2]]);

// const aHash2 = Buffer.from(
//   crypto.createHash("sha256").update("a").digest("binary"),
//   "binary"
// );
// console.log(aHash2.length);
// const re2 = bufferToBitArray(aHash2);
// console.log(re2.length);
// const res2 = arrayToString(re2);
// console.log(res2.length);
// console.log(res2);

const as = divideBit(sha256InBinaryString("a"));
print("a", as);
const bs = divideBit(sha256InBinaryString("b"));

print("b", bs);

print("?", divideBit(sha256InBinaryString("c")));

let i = 0;
for (i = 0; i < 100000; i++) {
  const b = Buffer.from(i.toString(16), "hex");
  const re = divideBit(sha256InBinaryString(b));
  if (re[0].slice(0, 8) === "00000000") {
    console.log(i);
    console.log(re);
    break;
  }
}

print(
  `${i}`,
  divideBit(sha256InBinaryString(Buffer.from(i.toString(16), "hex")))
);
