#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
# Adapted from FFmpeg's libavcodec/sipr16k.c and sipr16kdata.h (LGPL-2.1-or-later).
# Copyright (c) 2008 Vladimir Voroshilov
# Copyright (c) 2009 Vitor Sessak
# Modified for this project: Python/NumPy port and JSON tables. See README.md.
"""Convert audio to and from Actions ``.act`` voice-prompt files.

An ``.act`` file is a 2-byte header (``e1 d3``) followed by 20-byte frames of
ACELP.net 16 kbit/s speech (VoiceAge/Sipro "sipr" 16k mode): 16 kHz mono,
160 samples (10 ms) per frame.  With each 16-bit word byte-swapped, a frame
is FFmpeg's sipr 16k packet: fields packed LSB-first (little-endian bit reader).

The decoder is a float port of FFmpeg's ``sipr16k.c``; the encoder is an
analysis-by-synthesis CELP encoder that tracks that decoder's state exactly.
Codebook tables come from FFmpeg (``data/act_tables.json``).
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import wave
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

HEADER = b"\xe1\xd3"
FRAME_BYTES = 20
SAMPLE_RATE = 16000
ORDER = 16
SUBFR = 80
FRAME = 2 * SUBFR
PITCH_MIN = 30
PITCH_MAX = 281
EXC_HISTORY = 11 + PITCH_MAX  # L_INTERPOL + PITCH_MAX
LSF_MIN_SPACING = 0.0125 * math.pi / 2
MR_ENERGY = 19.0 - 15.0 / (0.05 * math.log(10) / math.log(2))
POW_0_5 = 0.5 ** np.arange(1, ORDER + 1)

_T = json.loads((Path(__file__).with_name("data") / "act_tables.json").read_text())
PRED = np.array(_T["pred_16k"])
QU = np.array(_T["qu"])
GAIN_CB = np.array(_T["gain_cb_16k"])
GAIN_PITCH_CB = np.array(_T["gain_pitch_cb_16k"])
MEAN_LSF = np.array(_T["mean_lsf_16k"])
SINC_WIN = np.array(_T["sinc_win"])
LSF_CBS = [np.array(_T[f"lsf_cb{i}_16k"]) for i in range(1, 6)]
LSF_SPLITS = [(0, 3), (3, 6), (6, 9), (9, 12), (12, 16)]

SUBFRAME_FIELDS = lambda first: [9 if first else 6, 4] + [4, 5] * 5 + [5]
FIELD_BITS = [1, 7, 8, 7, 7, 7] + SUBFRAME_FIELDS(True) + SUBFRAME_FIELDS(False)
assert sum(FIELD_BITS) == FRAME_BYTES * 8


@dataclass
class Subframe:
    pitch: int = 0
    gp: int = 0
    fc: list[int] = field(default_factory=lambda: [0] * 10)
    gc: int = 0


@dataclass
class Params:
    ma: int = 0
    vq: list[int] = field(default_factory=lambda: [0] * 5)
    sub: list[Subframe] = field(default_factory=lambda: [Subframe(), Subframe()])

    def values(self) -> list[int]:
        out = [self.ma, *self.vq]
        for s in self.sub:
            out += [s.pitch, s.gp, *s.fc, s.gc]
        return out

    @classmethod
    def from_values(cls, v: list[int]) -> "Params":
        subs = [Subframe(v[6 + 13 * i], v[7 + 13 * i], list(v[8 + 13 * i:18 + 13 * i]), v[18 + 13 * i])
                for i in range(2)]
        return cls(v[0], list(v[1:6]), subs)


def unpack_frame(frame: bytes) -> Params:
    if len(frame) != FRAME_BYTES:
        raise ValueError(f"frame must be {FRAME_BYTES} bytes")
    bits = int.from_bytes(_swap16(frame), "little")
    values = []
    for width in FIELD_BITS:
        values.append(bits & ((1 << width) - 1))
        bits >>= width
    return Params.from_values(values)


def pack_frame(params: Params) -> bytes:
    bits = 0
    shift = 0
    for value, width in zip(params.values(), FIELD_BITS):
        if not 0 <= value < (1 << width):
            raise ValueError(f"field value {value} does not fit in {width} bits")
        bits |= value << shift
        shift += width
    return _swap16(bits.to_bytes(FRAME_BYTES, "little"))


def _swap16(data: bytes) -> bytes:
    return bytes(b for i in range(0, len(data), 2) for b in (data[i + 1], data[i]))


def split_act(data: bytes) -> list[bytes]:
    if data[:2] != HEADER:
        raise ValueError(f"not an .act file: header {data[:2].hex()} != {HEADER.hex()}")
    body = data[2:]
    if len(body) % FRAME_BYTES:
        raise ValueError(f"payload length {len(body)} is not a multiple of {FRAME_BYTES}")
    return [body[i:i + FRAME_BYTES] for i in range(0, len(body), FRAME_BYTES)]


# ---------------------------------------------------------------- DSP helpers

def lfilter_ar(a: np.ndarray, x: np.ndarray, mem: np.ndarray) -> np.ndarray:
    """out[n] = x[n] - sum(a[i] * out[n-1-i]); ``mem`` holds the last len(a) outputs (oldest first)."""
    p = len(a)
    buf = np.concatenate([mem, np.zeros(len(x))])
    ar = a[::-1]
    for n in range(len(x)):
        buf[p + n] = x[n] - np.dot(ar, buf[n:n + p])
    return buf[p:]


def fir(a: np.ndarray, x: np.ndarray, mem: np.ndarray) -> np.ndarray:
    """out[n] = x[n] + sum(a[i] * x[n-1-i]); ``mem`` holds the last len(a) inputs (oldest first)."""
    full = np.concatenate([mem, x])
    return np.convolve(full, np.concatenate([[1.0], a]))[len(mem):len(mem) + len(x)]


def lsp_to_lpc(lsp: np.ndarray) -> np.ndarray:
    def poly(v):
        f = np.array([1.0])
        for c in v:
            f = np.convolve(f, [1.0, -2.0 * c, 1.0])
        return f
    p = np.convolve(poly(lsp[0::2]), [1.0, 1.0])
    q = np.convolve(poly(lsp[1::2]), [1.0, -1.0])
    return (0.5 * (p + q))[1:ORDER + 1]


def lpc_to_lsf(a: np.ndarray) -> np.ndarray | None:
    full = np.concatenate([[1.0], a, [0.0]])
    rev = full[::-1]
    angles = []
    for poly in (full + rev, full - rev):
        roots = np.roots(poly)
        ang = np.angle(roots)
        angles += [w for w in ang if 1e-4 < w < math.pi - 1e-4]
    if len(angles) != ORDER:
        return None
    return np.sort(np.array(angles))


def levinson(r: np.ndarray) -> np.ndarray:
    a = np.zeros(ORDER)
    err = r[0]
    for i in range(ORDER):
        k = -(r[i + 1] + np.dot(a[:i], r[i:0:-1])) / err
        a[:i] = a[:i] + k * a[:i][::-1]
        a[i] = k
        err *= 1 - k * k
        if err <= 0:
            break
    return a


def adaptive_vector(exc: np.ndarray, pos: int, delay3: int) -> np.ndarray:
    """Fill exc[pos:pos+80] in place with the interpolated pitch vector (FFmpeg ff_acelp_interpolatef)."""
    t_int = ((delay3 + 2) * 10923) >> 15
    frac = delay3 + 2 - 3 * t_int + 1
    k = np.arange(10)
    # taps over offsets -10..9 relative to (pos + n - t_int + 1)
    taps = np.concatenate([SINC_WIN[3 * (k[::-1] + 1) - frac], SINC_WIN[3 * k + frac]])
    base = pos - t_int + 1
    step = t_int - 10
    n = 0
    while n < SUBFR:
        m = min(step, SUBFR - n)
        seg = exc[base + n - 10:base + n + m + 9]
        exc[pos + n:pos + n + m] = np.correlate(seg, taps, "valid")
        n += m
    return exc[pos:pos + SUBFR]


def decode_delay(index: int, first: bool, lag_prev: int) -> int:
    if first:
        return index + 88 if index < 390 else 3 * index - 690
    if index < 62:
        pmin = min(max(lag_prev - 10, PITCH_MIN), PITCH_MAX - 19)
        return 3 * pmin + index - 2
    return 3 * lag_prev


def pulse_positions(fc: list[int]) -> tuple[list[int], list[float]]:
    xs, ys = [], []
    for t in range(5):
        pos1 = 5 * (fc[2 * t + 1] & 15) + t
        pos2 = 5 * (fc[2 * t] & 15) + t
        sign = -1.0 if fc[2 * t + 1] & 16 else 1.0
        xs += [pos2, pos1]
        ys += [-sign if pos2 < pos1 else sign, sign]
    return xs, ys


def sharpen(xs, ys, lag: int, fac: float) -> np.ndarray:
    v = np.zeros(SUBFR)
    for x, y in zip(xs, ys):
        while x < SUBFR:
            v[x] += y
            y *= fac
            x += lag
    return v


def predicted_gain(fixed: np.ndarray, energy_hist: np.ndarray) -> float:
    energy = MR_ENERGY + float(np.dot(PRED, energy_hist))
    return math.sqrt(SUBFR) * 10 ** (energy / 20) / math.sqrt(0.01 + float(np.dot(fixed, fixed)))


# ------------------------------------------------------------------- decoder

class Decoder:
    def __init__(self):
        self.lsf_hist = np.zeros(ORDER)
        self.lsp_prev = np.cos(np.arange(1, ORDER + 1) * math.pi / (ORDER + 1))
        self.exc = np.zeros(EXC_HISTORY + FRAME)
        self.synth_mem = np.zeros(ORDER)
        self.lag_prev = 180
        self.energy_hist = np.full(2, -14.0)
        self.iir_mem = np.zeros(ORDER)
        self.filt = [np.zeros(ORDER), np.zeros(ORDER)]
        self.mem_preemph = np.zeros(ORDER)

    def decode_lsf(self, ma: int, vq: list[int]) -> list[np.ndarray]:
        q = np.concatenate([cb[i] for cb, i in zip(LSF_CBS, vq)])
        lsf = (1 - QU[ma]) * q + QU[ma] * self.lsf_hist + MEAN_LSF
        self.lsf_hist = q
        prev = 0.0
        for i in range(ORDER):
            prev = lsf[i] = max(lsf[i], prev + LSF_MIN_SPACING)
        lsp = np.cos(lsf)
        az = [lsp_to_lpc((lsp + self.lsp_prev) * 0.5), lsp_to_lpc(lsp)]
        self.lsp_prev = lsp
        return az

    def subframe(self, i: int, sub: Subframe, az: np.ndarray) -> np.ndarray:
        pos = EXC_HISTORY + i * SUBFR
        delay3 = decode_delay(sub.pitch, i == 0, self.lag_prev)
        gp = GAIN_PITCH_CB[sub.gp]
        lag = ((delay3 + 1) * 10923) >> 15
        self.lag_prev = lag
        adaptive = adaptive_vector(self.exc, pos, delay3).copy()
        xs, ys = pulse_positions(sub.fc)
        fixed = sharpen(xs, ys, lag, min(gp, 1.0))
        gc = GAIN_CB[sub.gc] * predicted_gain(fixed, self.energy_hist)
        self.energy_hist = np.array([20 * math.log10(GAIN_CB[sub.gc]), self.energy_hist[0]])
        self.exc[pos:pos + SUBFR] = gp * adaptive + gc * fixed
        synth = lfilter_ar(az, self.exc[pos:pos + SUBFR], self.synth_mem)
        self.synth_mem = synth[-ORDER:].copy()
        return synth

    def finish_frame(self, synth: np.ndarray, az1: np.ndarray) -> np.ndarray:
        self.exc[:EXC_HISTORY] = self.exc[FRAME:FRAME + EXC_HISTORY].copy()
        self.filt[0] = self.iir_mem * POW_0_5
        old = lfilter_ar(self.filt[1], synth[:30], self.mem_preemph)
        out = lfilter_ar(self.filt[0], synth, self.mem_preemph)
        self.mem_preemph = out[-ORDER:].copy()
        self.filt = [self.filt[1], self.filt[0]]
        s = np.arange(30) / 30.0
        out[:30] = old + s * (out[:30] - old)
        self.iir_mem = az1.copy()
        return out

    def decode_frame(self, params: Params) -> np.ndarray:
        az = self.decode_lsf(params.ma, params.vq)
        synth = np.concatenate([self.subframe(i, params.sub[i], az[i]) for i in range(2)])
        return self.finish_frame(synth, az[1])


def decode(data: bytes) -> np.ndarray:
    dec = Decoder()
    frames = split_act(data)
    if not frames:
        return np.zeros(0)
    return np.concatenate([dec.decode_frame(unpack_frame(f)) for f in frames])


# ------------------------------------------------------------------- encoder

GAMMA1, GAMMA2 = 0.92, 0.6
LAG_WINDOW = np.exp(-0.5 * (2 * math.pi * 60.0 * np.arange(ORDER + 1) / SAMPLE_RATE) ** 2)
LPC_WINDOW = np.hamming(240)


class Encoder:
    def __init__(self):
        self.dec = Decoder()
        self.lsp_prev_unq = self.dec.lsp_prev.copy()
        self.lsf_prev_unq = np.arccos(self.lsp_prev_unq)
        self.err_mem = np.zeros(ORDER)
        self.werr_mem = np.zeros(ORDER)

    def _lpc(self, seg: np.ndarray) -> np.ndarray:
        w = seg * LPC_WINDOW
        r = np.array([np.dot(w[:len(w) - k], w[k:]) for k in range(ORDER + 1)]) * LAG_WINDOW
        r[0] = r[0] * 1.0001 + 1e-9
        return levinson(r)

    def _quantize_lsf(self, lsf: np.ndarray) -> tuple[int, list[int]]:
        d = np.diff(np.concatenate([[0.0], lsf, [math.pi]]))
        weight = 1 / d[:-1] + 1 / d[1:]
        best = None
        for ma in (0, 1):
            target = (lsf - MEAN_LSF - QU[ma] * self.dec.lsf_hist) / (1 - QU[ma])
            idx, err = [], 0.0
            for cb, (lo, hi) in zip(LSF_CBS, LSF_SPLITS):
                e = ((cb - target[lo:hi]) ** 2 * weight[lo:hi]).sum(1)
                j = int(np.argmin(e))
                idx.append(j)
                err += e[j] * (1 - QU[ma]) ** 2
            if best is None or err < best[0]:
                best = (err, ma, idx)
        return best[1], best[2]

    @staticmethod
    def _impulse(aq, num, den) -> np.ndarray:
        delta = np.zeros(SUBFR)
        delta[0] = 1.0
        h = lfilter_ar(aq, delta, np.zeros(ORDER))
        return lfilter_ar(den, fir(num, h, np.zeros(ORDER)), np.zeros(ORDER))

    def _pitch_candidates(self, first: bool) -> list[tuple[int, int]]:
        if first:
            return [(i, i + 88 if i < 390 else 3 * i - 690) for i in range(512)]
        return [(i, decode_delay(i, False, self.dec.lag_prev)) for i in range(63)]

    def _search_pitch(self, pos, first, target, h):
        exc = self.dec.exc
        def score(delay3):
            v = adaptive_vector(exc.copy(), pos, delay3)
            y = np.convolve(v, h)[:SUBFR]
            c, e = float(np.dot(target, y)), float(np.dot(y, y))
            return (c * c / e if c > 0 and e > 0 else 0.0), y
        cands = self._pitch_candidates(first)
        if first:
            ints = [c for c in cands if c[1] % 3 == 0]
            best_int = max(ints, key=lambda c: score(c[1])[0])
            cands = [c for c in cands if abs(c[1] - best_int[1]) <= 3]
        best = None
        for idx, d3 in cands:
            s, y = score(d3)
            if best is None or s > best[0]:
                best = (s, idx, d3, y)
        return best[1:]

    @staticmethod
    def _search_pulses(target: np.ndarray, hs: np.ndarray) -> tuple[list[int], list[float]]:
        H = np.zeros((SUBFR, SUBFR))
        for m in range(SUBFR):
            H[m:, m] = hs[:SUBFR - m]
        d = H.T @ target
        phi = H.T @ H
        sign = np.where(d >= 0, 1.0, -1.0)
        dd = sign * d
        pp = phi * np.outer(sign, sign)
        tracks = [np.arange(t, SUBFR, 5) for t in range(5)]
        slots: list[int | None] = [None] * 10  # slot 2t, 2t+1 belong to track t

        def gain(exclude):
            ps = [p for k, p in enumerate(slots) if p is not None and k != exclude]
            c = sum(dd[p] for p in ps)
            r = pp[ps].sum(0) if ps else np.zeros(SUBFR)
            e = float(sum(r[p] for p in ps))
            return c, e, r

        for _ in range(10):
            c, e, r = gain(-1)
            best = None
            for k in range(10):
                if slots[k] is not None:
                    continue
                cand = tracks[k // 2]
                num = (c + dd[cand]) ** 2
                den = e + 2 * r[cand] + pp[cand, cand]
                j = int(np.argmax(num / np.maximum(den, 1e-12)))
                val = num[j] / max(den[j], 1e-12)
                if best is None or val > best[0]:
                    best = (val, k, int(cand[j]))
            slots[best[1]] = best[2]
        for _ in range(2):
            for k in range(10):
                c, e, r = gain(k)
                cand = tracks[k // 2]
                num = (c + dd[cand]) ** 2
                den = e + 2 * r[cand] + pp[cand, cand]
                slots[k] = int(cand[int(np.argmax(num / np.maximum(den, 1e-12)))])
        return slots, [float(sign[p]) for p in slots]

    @staticmethod
    def _pulse_indices(slots, signs) -> list[int]:
        fc = [0] * 10
        for t in range(5):
            (pa, sa), (pb, sb) = sorted([(slots[2 * t], signs[2 * t]), (slots[2 * t + 1], signs[2 * t + 1])])
            if sa == sb:
                pos1, pos2, sign = pa, pb, sa
            else:
                pos1, pos2, sign = pb, pa, sb
            fc[2 * t + 1] = (pos1 - t) // 5 | (16 if sign < 0 else 0)
            fc[2 * t] = (pos2 - t) // 5
        return fc

    def encode_frame(self, speech: np.ndarray, lookahead: np.ndarray, prior: np.ndarray) -> bytes:
        dec = self.dec
        # Pre-compensate the decoder's 1/A(z/0.5) post-filter.
        post = dec.iir_mem * POW_0_5
        target_all = fir(post, np.concatenate([speech, lookahead]), prior)
        target = target_all[:FRAME]

        a = self._lpc(target_all[:240])
        lsf = lpc_to_lsf(a)
        if lsf is None or np.any(np.diff(lsf) <= 0):
            lsf = self.lsf_prev_unq.copy()
        params = Params()
        params.ma, params.vq = self._quantize_lsf(lsf)
        az = dec.decode_lsf(params.ma, params.vq)
        lsp = np.cos(lsf)
        aw = [lsp_to_lpc((lsp + self.lsp_prev_unq) * 0.5), lsp_to_lpc(lsp)]
        self.lsp_prev_unq, self.lsf_prev_unq = lsp, lsf

        synth_frame = []
        for i in range(2):
            aq = az[i]
            num, den = aw[i] * GAMMA1 ** np.arange(1, ORDER + 1), aw[i] * GAMMA2 ** np.arange(1, ORDER + 1)
            s = target[i * SUBFR:(i + 1) * SUBFR]
            zir = lfilter_ar(aq, np.zeros(SUBFR), dec.synth_mem)
            e0 = s - zir
            x = lfilter_ar(den, fir(num, e0, self.err_mem), self.werr_mem)
            h = self._impulse(aq, num, den)

            pos = EXC_HISTORY + i * SUBFR
            pidx, delay3, y = self._search_pitch(pos, i == 0, x, h)
            lag = ((delay3 + 1) * 10923) >> 15
            yy = float(np.dot(y, y))
            gp_opt = float(np.dot(x, y)) / yy if yy > 0 else 0.0
            gp0 = int(np.argmin(np.abs(GAIN_PITCH_CB - min(max(gp_opt, 0.0), 1.0))))
            x2 = x - GAIN_PITCH_CB[gp0] * y
            comb = sharpen([0], [1.0], lag, min(GAIN_PITCH_CB[gp0], 1.0))
            hs = np.convolve(h, comb)[:SUBFR]
            slots, signs = self._search_pulses(x2, hs)

            best = None
            for g in range(len(GAIN_PITCH_CB)):
                gp = GAIN_PITCH_CB[g]
                fixed = sharpen(slots, signs, lag, min(gp, 1.0))
                z = np.convolve(fixed, h)[:SUBFR]
                gains = GAIN_CB * predicted_gain(fixed, dec.energy_hist)
                resid = x - gp * y
                err = float(np.dot(resid, resid)) - 2 * gains * float(np.dot(resid, z)) + gains ** 2 * float(np.dot(z, z))
                k = int(np.argmin(err))
                if best is None or err[k] < best[0]:
                    best = (err[k], g, k)
            sub = Subframe(pidx, best[1], self._pulse_indices(slots, signs), best[2])
            params.sub[i] = sub
            synth = dec.subframe(i, sub, aq)
            err = s - synth
            werr = lfilter_ar(den, fir(num, err, self.err_mem), self.werr_mem)
            self.err_mem, self.werr_mem = err[-ORDER:].copy(), werr[-ORDER:].copy()
            synth_frame.append(synth)
        dec.finish_frame(np.concatenate(synth_frame), az[1])
        return pack_frame(params)


def encode(pcm: np.ndarray) -> bytes:
    pcm = np.asarray(pcm, dtype=float)
    frames = max(1, -(-len(pcm) // FRAME))
    padded = np.zeros(frames * FRAME + FRAME + ORDER)
    padded[ORDER:ORDER + len(pcm)] = pcm
    enc = Encoder()
    out = bytearray(HEADER)
    for f in range(frames):
        start = ORDER + f * FRAME
        out += enc.encode_frame(padded[start:start + FRAME], padded[start + FRAME:start + FRAME + 80],
                                padded[start - ORDER:start])
    return bytes(out)


# --------------------------------------------------------------------- audio I/O

def resample(x: np.ndarray, src: int, dst: int) -> np.ndarray:
    if src == dst or len(x) == 0:
        return x
    n_out = int(round(len(x) * dst / src))
    spec = np.fft.rfft(x)
    n_bins = n_out // 2 + 1
    out = np.zeros(n_bins, dtype=complex)
    k = min(len(spec), n_bins)
    out[:k] = spec[:k]
    return np.fft.irfft(out, n_out) * (n_out / len(x))


def read_audio(path: Path) -> np.ndarray:
    """Return mono float samples in [-1, 1] at 16 kHz."""
    if path.suffix.lower() == ".act":
        return decode(path.read_bytes())
    try:
        with wave.open(str(path), "rb") as w:
            rate, ch, width = w.getframerate(), w.getnchannels(), w.getsampwidth()
            raw = w.readframes(w.getnframes())
        if width == 1:
            x = (np.frombuffer(raw, np.uint8).astype(float) - 128) / 128
        elif width == 3:
            b = np.frombuffer(raw, np.uint8).reshape(-1, 3)
            x = ((b[:, 0].astype(np.int32) | b[:, 1].astype(np.int32) << 8 | b[:, 2].astype(np.int32) << 16)
                 << 8 >> 8) / 2 ** 23
        else:
            x = np.frombuffer(raw, {2: "<i2", 4: "<i4"}[width]).astype(float) / 2 ** (8 * width - 1)
        x = x.reshape(-1, ch).mean(1)
    except (wave.Error, EOFError):
        try:
            import av
        except ImportError:
            raise SystemExit(f"{path}: not a PCM WAV; install PyAV (pip install av) or convert it to WAV first")
        with av.open(str(path)) as container:
            resampler = av.AudioResampler("flt", "mono", SAMPLE_RATE)
            chunks = [f.to_ndarray().ravel() for frame in container.decode(audio=0)
                      for f in resampler.resample(frame)]
            chunks += [f.to_ndarray().ravel() for f in resampler.resample(None)]
        return np.concatenate(chunks).astype(float) if chunks else np.zeros(0)
    return resample(x, rate, SAMPLE_RATE)


def write_wav(path: Path, pcm: np.ndarray) -> None:
    data = (np.clip(pcm, -1, 1) * 32767).round().astype("<i2").tobytes()
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(SAMPLE_RATE)
        w.writeframes(data)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("decode", help=".act -> 16 kHz mono WAV")
    d.add_argument("input", type=Path)
    d.add_argument("output", type=Path)
    e = sub.add_parser("encode", help="audio (WAV, or anything PyAV reads) -> .act")
    e.add_argument("input", type=Path)
    e.add_argument("output", type=Path)
    e.add_argument("--peak-dbfs", type=float, help="normalize peak level first (stock prompts peak near -11)")
    e.add_argument("--max-seconds", type=float, help="refuse inputs longer than this")
    i = sub.add_parser("info", help="show .act frame count and duration")
    i.add_argument("input", type=Path)
    args = p.parse_args(argv)

    if args.cmd == "decode":
        pcm = decode(args.input.read_bytes())
        write_wav(args.output, pcm)
        print(f"{args.output}: {len(pcm) / SAMPLE_RATE:.3f} s, peak {20 * math.log10(max(np.abs(pcm).max(), 1e-9)):.1f} dBFS")
    elif args.cmd == "encode":
        pcm = read_audio(args.input)
        if args.max_seconds is not None and len(pcm) > args.max_seconds * SAMPLE_RATE:
            raise SystemExit(f"{args.input}: {len(pcm) / SAMPLE_RATE:.3f} s exceeds --max-seconds {args.max_seconds}")
        if args.peak_dbfs is not None and np.abs(pcm).max() > 0:
            pcm = pcm * (10 ** (args.peak_dbfs / 20) / np.abs(pcm).max())
        data = encode(pcm)
        args.output.write_bytes(data)
        peak = np.abs(decode(data)).max()
        print(f"{args.output}: {len(data)} bytes, {(len(data) - 2) // FRAME_BYTES} frames, "
              f"{(len(data) - 2) // FRAME_BYTES * FRAME / SAMPLE_RATE:.3f} s, "
              f"decoded peak {20 * math.log10(max(peak, 1e-9)):.1f} dBFS")
        if peak >= 1.0:
            print("warning: decoded output clips; re-encode with a lower --peak-dbfs", file=sys.stderr)
    else:
        frames = split_act(args.input.read_bytes())
        print(f"{args.input}: {len(frames)} frames, {len(frames) * FRAME / SAMPLE_RATE:.3f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
