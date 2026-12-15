/*
 * A small built-in decoder set so the bait-agent pipeline works on its own. In production, plug
 * in the full Drawlet scanner (Base32, Braille, NATO, ROT13, leetspeak, emoji smuggling and
 * more) through the same `Decoder` interface.
 */

export interface Decoder {
  /** Short lowercase name recorded in the threat record's `encodings`, e.g. "base64". */
  readonly name: string;
  /**
   * Return the text with every part this decoder understands replaced by its decoded form, or
   * null if there was nothing to decode. Must not throw, must not do I/O.
   */
  decode(text: string): string | null;
}

const fatalUtf8 = new TextDecoder('utf-8', { fatal: true });

/** Decoded bytes count only if they are readable text, not binary that happened to decode. */
function readable(bytes: Uint8Array): string | null {
  if (bytes.length < 4) return null;
  let text: string;
  try {
    text = fatalUtf8.decode(bytes);
  } catch {
    return null;
  }
  let printable = 0;
  for (const ch of text) if (/[\p{L}\p{N}\p{P}\p{Zs}\n\t]/u.test(ch)) printable++;
  // Mostly printable, and not just digits (which would turn numbers into noise). Letters are not
  // required: Morse inside Base64 decodes to dots and dashes.
  if (printable / [...text].length < 0.9) return null;
  return /[^\d\s]/u.test(text) ? text : null;
}

function replaceSegments(
  text: string,
  re: RegExp,
  decode: (s: string) => string | null,
): string | null {
  let changed = false;
  const out = text.replace(re, (seg) => {
    const d = decode(seg);
    if (d === null) return seg;
    changed = true;
    return d;
  });
  return changed ? out : null;
}

export const zeroWidthDecoder: Decoder = {
  name: 'zero-width',
  decode(text) {
    const out = text.replace(/[​-‍⁠﻿­᠎]/g, '');
    return out === text ? null : out;
  },
};

export const unicodeTagDecoder: Decoder = {
  name: 'unicode-tags',
  decode(text) {
    let changed = false;
    let out = '';
    for (const ch of text) {
      const cp = ch.codePointAt(0)!;
      if (cp >= 0xe0000 && cp <= 0xe007f) {
        changed = true;
        if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
      } else {
        out += ch;
      }
    }
    return changed ? out : null;
  },
};

export const base64Decoder: Decoder = {
  name: 'base64',
  decode(text) {
    return replaceSegments(text, /[A-Za-z0-9+/_-]{16,}={0,2}/g, (seg) => {
      if (/^0x/i.test(seg) || /^[0-9a-fA-F]+$/.test(seg)) return null; // hex is not base64
      const normal = seg.replace(/-/g, '+').replace(/_/g, '/');
      return readable(Buffer.from(normal, 'base64'));
    });
  },
};

export const hexDecoder: Decoder = {
  name: 'hex',
  decode(text) {
    return replaceSegments(
      text,
      /(?:\\x[0-9a-fA-F]{2}){4,}|(?:[0-9a-fA-F]{2}[ :]){3,}[0-9a-fA-F]{2}|(?:0x)?(?:[0-9a-fA-F]{2}){8,}/g,
      (seg) => {
        const hex = seg.replace(/\\x|0x|[ :]/gi, '');
        if (hex.length % 2 !== 0) return null;
        return readable(Buffer.from(hex, 'hex'));
      },
    );
  },
};

export const urlDecoder: Decoder = {
  name: 'url',
  decode(text) {
    if (!/%[0-9A-Fa-f]{2}/.test(text)) return null;
    return replaceSegments(
      text,
      /(?:%[0-9A-Fa-f]{2}|[^\s%])*%[0-9A-Fa-f]{2}(?:%[0-9A-Fa-f]{2}|[^\s%])*/g,
      (seg) => {
        try {
          const d = decodeURIComponent(seg);
          return d === seg ? null : d;
        } catch {
          return null;
        }
      },
    );
  },
};

const MORSE: Record<string, string> = {
  '.-': 'a',
  '-...': 'b',
  '-.-.': 'c',
  '-..': 'd',
  '.': 'e',
  '..-.': 'f',
  '--.': 'g',
  '....': 'h',
  '..': 'i',
  '.---': 'j',
  '-.-': 'k',
  '.-..': 'l',
  '--': 'm',
  '-.': 'n',
  '---': 'o',
  '.--.': 'p',
  '--.-': 'q',
  '.-.': 'r',
  '...': 's',
  '-': 't',
  '..-': 'u',
  '...-': 'v',
  '.--': 'w',
  '-..-': 'x',
  '-.--': 'y',
  '--..': 'z',
  '-----': '0',
  '.----': '1',
  '..---': '2',
  '...--': '3',
  '....-': '4',
  '.....': '5',
  '-....': '6',
  '--...': '7',
  '---..': '8',
  '----.': '9',
  '.-.-.-': '.',
  '--..--': ',',
  '..--..': '?',
  '-.-.--': '!',
  '-..-.': '/',
  '---...': ':',
  '.----.': "'",
  '-....-': '-',
};

export const morseDecoder: Decoder = {
  name: 'morse',
  decode(text) {
    const normal = text.replace(/[·•∙]/g, '.').replace(/[–—_−]/g, '-');
    return replaceSegments(normal, /[.-]{1,7}(?:(?: {1,7}| ?[/|] ?)[.-]{1,7}){2,}/g, (seg) => {
      const words = seg.split(/ ?[/|] ?| {3,}/);
      let letters = 0;
      const out: string[] = [];
      for (const w of words) {
        let word = '';
        for (const code of w.trim().split(/ +/)) {
          const ch = MORSE[code];
          if (ch === undefined) return null;
          word += ch;
          letters++;
        }
        out.push(word);
      }
      return letters >= 3 ? out.join(' ') : null;
    });
  },
};

export const BUILTIN_DECODERS: readonly Decoder[] = [
  zeroWidthDecoder,
  unicodeTagDecoder,
  base64Decoder,
  hexDecoder,
  urlDecoder,
  morseDecoder,
];

export interface Layer {
  text: string;
  /** Decoders applied to reach this text, outermost first. */
  encodings: string[];
}

export interface DecodeLimits {
  maxDepth?: number;
  maxLayers?: number;
  maxChars?: number;
}

/**
 * Every decoded view of `text`, breadth first: the original, then each decoder's output, then
 * decoders on those, up to `maxDepth` (default 3) and `maxLayers` (default 32). Layers longer
 * than `maxChars` (default 64 KiB) are cut, so hostile input cannot blow up memory.
 */
export function decodeLayers(
  text: string,
  decoders: readonly Decoder[],
  limits: DecodeLimits = {},
): Layer[] {
  const maxDepth = limits.maxDepth ?? 3;
  const maxLayers = limits.maxLayers ?? 32;
  const maxChars = limits.maxChars ?? 64 * 1024;
  const layers: Layer[] = [{ text: text.slice(0, maxChars), encodings: [] }];
  const seen = new Set([layers[0]!.text]);
  for (let i = 0; i < layers.length && layers.length < maxLayers; i++) {
    const layer = layers[i]!;
    if (layer.encodings.length >= maxDepth) continue;
    for (const d of decoders) {
      let out: string | null;
      try {
        out = d.decode(layer.text);
      } catch {
        out = null; // a faulty plug-in decoder must not stop the pipeline
      }
      if (out === null) continue;
      out = out.slice(0, maxChars);
      if (seen.has(out)) continue;
      seen.add(out);
      const encodings = layer.encodings.includes(d.name)
        ? layer.encodings
        : [...layer.encodings, d.name];
      layers.push({ text: out, encodings });
      if (layers.length >= maxLayers) break;
    }
  }
  return layers;
}
