const MOD = 26;
const A_CODE = "A".charCodeAt(0);

function cleanAlpha(text, mergeJ = false) {
  let s = text.toUpperCase().replace(/[^A-Z]/g, "");
  if (mergeJ) s = s.replace(/J/g, "I");
  return s;
}

function gcd(a, b) {
  a = Math.abs(a);
  b = Math.abs(b);
  while (b !== 0) {
    [a, b] = [b, a % b];
  }
  return a;
}

function mod(n, m = MOD) {
  return ((n % m) + m) % m;
}

function modInverse(a, m = MOD) {
  a = mod(a, m);
  for (let x = 1; x < m; x++) {
    if ((a * x) % m === 1) return x;
  }
  throw new Error(`No modular inverse for ${a} mod ${m}`);
}

// 1. AFFINE CIPHER: E(x) = (a*x + b) mod 26
export function affineEncrypt(plaintext, a, b) {
  a = Number(a);
  b = Number(b);
  if (gcd(a, MOD) !== 1) {
    throw new Error("'a' must be coprime with 26 (e.g., 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25).");
  }
  const clean = cleanAlpha(plaintext);
  return [...clean]
    .map((ch) => {
      const x = ch.charCodeAt(0) - A_CODE;
      return String.fromCharCode(A_CODE + mod(a * x + b));
    })
    .join("");
}

export function affineDecrypt(ciphertext, a, b) {
  a = Number(a);
  b = Number(b);
  const aInv = modInverse(a, MOD);
  const clean = cleanAlpha(ciphertext);
  return [...clean]
    .map((ch) => {
      const y = ch.charCodeAt(0) - A_CODE;
      return String.fromCharCode(A_CODE + mod(aInv * (y - b)));
    })
    .join("");
}

// 2. HILL CIPHER (2x2 matrix: [[k00, k01], [k10, k11]])
function hillDet2x2(k) {
  return mod(k[0][0] * k[1][1] - k[0][1] * k[1][0], MOD);
}

function hillInv2x2(k) {
  const det = hillDet2x2(k);
  if (gcd(det, MOD) !== 1) {
    throw new Error("2x2 Hill matrix is not invertible mod 26 (gcd(det, 26) must be 1).");
  }
  const detInv = modInverse(det, MOD);
  return [
    [mod(detInv * k[1][1]), mod(-detInv * k[0][1])],
    [mod(-detInv * k[1][0]), mod(detInv * k[0][0])],
  ];
}

export function hillEncrypt2x2(plaintext, keyMatrix, padChar = "X") {
  hillInv2x2(keyMatrix); // validate invertibility upfront
  let clean = cleanAlpha(plaintext);
  if (clean.length % 2 !== 0) clean += padChar;

  let out = "";
  for (let i = 0; i < clean.length; i += 2) {
    const x0 = clean.charCodeAt(i) - A_CODE;
    const x1 = clean.charCodeAt(i + 1) - A_CODE;
    const y0 = mod(keyMatrix[0][0] * x0 + keyMatrix[0][1] * x1);
    const y1 = mod(keyMatrix[1][0] * x0 + keyMatrix[1][1] * x1);
    out += String.fromCharCode(A_CODE + y0, A_CODE + y1);
  }
  return out;
}

export function hillDecrypt2x2(ciphertext, keyMatrix) {
  const inv = hillInv2x2(keyMatrix);
  const clean = cleanAlpha(ciphertext);
  if (clean.length % 2 !== 0) {
    throw new Error("Hill ciphertext length must be even.");
  }

  let out = "";
  for (let i = 0; i < clean.length; i += 2) {
    const y0 = clean.charCodeAt(i) - A_CODE;
    const y1 = clean.charCodeAt(i + 1) - A_CODE;
    const x0 = mod(inv[0][0] * y0 + inv[0][1] * y1);
    const x1 = mod(inv[1][0] * y0 + inv[1][1] * y1);
    out += String.fromCharCode(A_CODE + x0, A_CODE + x1);
  }
  return out;
}

// 3. PLAYFAIR CIPHER (5x5 grid, I/J merged)
function buildPlayfairGrid(key) {
  const alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"; // no J
  const seed = cleanAlpha(key, true) + alphabet;
  const seen = new Set();
  const letters = [];

  for (const ch of seed) {
    if (!seen.has(ch)) {
      seen.add(ch);
      letters.push(ch);
    }
  }

  const grid = [];
  const pos = new Map();
  for (let r = 0; r < 5; r++) {
    grid[r] = letters.slice(r * 5, r * 5 + 5);
    for (let c = 0; c < 5; c++) {
      pos.set(grid[r][c], [r, c]);
    }
  }
  return { grid, pos };
}

function preparePlayfairDigraphs(text, filler = "X") {
  const clean = cleanAlpha(text, true);
  const pairs = [];
  let i = 0;

  while (i < clean.length) {
    const a = clean[i];
    if (i + 1 >= clean.length) {
      pairs.push([a, filler]);
      i += 1;
    } else if (a === clean[i + 1]) {
      pairs.push([a, filler]);
      i += 1;
    } else {
      pairs.push([a, clean[i + 1]]);
      i += 2;
    }
  }
  return pairs;
}

export function playfairEncrypt(plaintext, key, filler = "X") {
  const { grid, pos } = buildPlayfairGrid(key);
  const pairs = preparePlayfairDigraphs(plaintext, filler);

  return pairs
    .map(([a, b]) => {
      const [r1, c1] = pos.get(a);
      const [r2, c2] = pos.get(b);
      if (r1 === r2) {
        return grid[r1][(c1 + 1) % 5] + grid[r2][(c2 + 1) % 5];
      }
      if (c1 === c2) {
        return grid[(r1 + 1) % 5][c1] + grid[(r2 + 1) % 5][c2];
      }
      return grid[r1][c2] + grid[r2][c1];
    })
    .join("");
}

export function playfairDecrypt(ciphertext, key) {
  const { grid, pos } = buildPlayfairGrid(key);
  const clean = cleanAlpha(ciphertext, true);
  if (clean.length % 2 !== 0) {
    throw new Error("Playfair ciphertext length must be even.");
  }

  let out = "";
  for (let i = 0; i < clean.length; i += 2) {
    const [r1, c1] = pos.get(clean[i]);
    const [r2, c2] = pos.get(clean[i + 1]);
    if (r1 === r2) {
      out += grid[r1][(c1 + 4) % 5] + grid[r2][(c2 + 4) % 5];
    } else if (c1 === c2) {
      out += grid[(r1 + 4) % 5][c1] + grid[(r2 + 4) % 5][c2];
    } else {
      out += grid[r1][c2] + grid[r2][c1];
    }
  }
  return out;
}
