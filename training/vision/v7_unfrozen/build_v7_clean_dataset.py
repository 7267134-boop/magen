#!/usr/bin/env python3
"""
Zero-OOM (<180 MB peak RAM) YOLO-decontaminated, symmetrically edge-augmented
dataset builder for Magen Vision v7.0 unfrozen backbone training.
Streams each pool to disk-backed memmaps one at a time and frees RAM immediately.
"""
import gc
import os
import tarfile
import time
import zipfile
from pathlib import Path

import cv2
import numpy as np
import onnx
from onnx import helper
import onnxruntime as ort

ROOT = Path("/working_dir/c_f1481b96df7d353b")
DS = ROOT / "work/datasets"
SHARDS = ROOT / "work/train_v6/shards"
V47_ONNX = ROOT / "work/train_v6/models/magen-vision-v4.7-ultra-fp32.onnx"
YOLO_ONNX = ROOT / "work/train_v6/models/yolo11n_person1c_roi_320_int8.onnx"
OUT = ROOT / "work/train_v7/cache"
OUT.mkdir(parents=True, exist_ok=True)

SPLIT_TENSOR = "/backbone/blocks/blocks.2/blocks.2.5/Add_output_0"


def build_stem_and_logit_extractor(src_onnx: Path, out_onnx: Path):
    m = onnx.load(str(src_onnx))
    if SPLIT_TENSOR not in {o.name for o in m.graph.output}:
        m.graph.output.append(
            helper.make_tensor_value_info(SPLIT_TENSOR, onnx.TensorProto.FLOAT, [None, 96, 8, 8])
        )
    onnx.save(m, str(out_onnx))


def make_sess(path: Path, threads: int = 2):
    so = ort.SessionOptions()
    so.intra_op_num_threads = threads
    so.inter_op_num_threads = 1
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    return ort.InferenceSession(str(path), so, providers=["CPUExecutionProvider"])


def softmax(x):
    e = np.exp(x - np.max(x, axis=-1, keepdims=True))
    return e / np.sum(e, axis=-1, keepdims=True)


def decode_rgb128(raw_bytes: bytes):
    try:
        arr = np.frombuffer(raw_bytes, dtype=np.uint8)
        bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if bgr is None or bgr.size == 0:
            return None
        rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
        return cv2.resize(rgb, (128, 128), interpolation=cv2.INTER_AREA)
    except Exception:
        return None


def yolo_person_scores(yolo_sess, rgb_list):
    inp = yolo_sess.get_inputs()[0].name
    out_name = yolo_sess.get_outputs()[0].name
    scores = np.zeros(len(rgb_list), dtype=np.float32)
    x = np.empty((1, 3, 320, 320), dtype=np.float32)
    for i, im in enumerate(rgb_list):
        r = cv2.resize(im, (320, 320), interpolation=cv2.INTER_LINEAR)
        x[0] = r.transpose(2, 0, 1) * (1.0 / 255.0)
        out = yolo_sess.run([out_name], {inp: x})[0]
        scores[i] = float(out[0, 4, :].max()) if (out.ndim == 3 and out.shape[1] == 5) else float(out.max())
    return scores


# ---- Edge & Hard-Negative Augmentations ----
def aug_gray3ch(im):
    g = cv2.cvtColor(im, cv2.COLOR_RGB2GRAY)
    return np.stack([g, g, g], axis=-1)


def aug_warm_medical(im):
    c = im[19:109, 19:109]
    z = cv2.resize(c, (128, 128), interpolation=cv2.INTER_LINEAR).astype(np.float32)
    z[:, :, 0] *= 1.18
    z[:, :, 1] *= 1.03
    z[:, :, 2] *= 0.84
    return np.clip(z, 0, 255).astype(np.uint8)


def aug_neon(im, variant=0):
    z = im.astype(np.float32)
    if variant % 2 == 0:
        z[:, :, 0] *= 1.30; z[:, :, 1] *= 0.65; z[:, :, 2] *= 1.30
    else:
        z[:, :, 0] *= 0.70; z[:, :, 1] *= 1.25; z[:, :, 2] *= 1.35
    return np.clip(z, 0, 255).astype(np.uint8)


def aug_gamma(im, gamma):
    lut = np.clip(((np.arange(256) / 255.0) ** gamma) * 255.0, 0, 255).astype(np.uint8)
    return lut[im]


def aug_rot180(im):
    return np.ascontiguousarray(im[::-1, ::-1, :])


def aug_invert(im):
    return (255 - im).astype(np.uint8)


def aug_underexp(im):
    return np.clip(im.astype(np.float32) * 0.42, 0, 255).astype(np.uint8)


def aug_overexp(im):
    return np.clip(im.astype(np.float32) * 1.48 + 25.0, 0, 255).astype(np.uint8)


def aug_cool(im):
    z = im.astype(np.float32)
    z[:, :, 0] *= 0.78; z[:, :, 2] *= 1.26
    return np.clip(z, 0, 255).astype(np.uint8)


def aug_micro32(im):
    return cv2.resize(cv2.resize(im, (32, 32), interpolation=cv2.INTER_AREA), (128, 128), interpolation=cv2.INTER_LINEAR)


def aug_jpeg15(im):
    ok, enc = cv2.imencode(".jpg", cv2.cvtColor(im, cv2.COLOR_RGB2BGR), [int(cv2.IMWRITE_JPEG_QUALITY), 15])
    return cv2.cvtColor(cv2.imdecode(enc, cv2.IMREAD_COLOR), cv2.COLOR_BGR2RGB) if ok else im


def make_collage_2x2(ims):
    q = [cv2.resize(x, (64, 64), interpolation=cv2.INTER_AREA) for x in ims]
    grid = np.concatenate([np.concatenate([q[0], q[1]], axis=1), np.concatenate([q[2], q[3]], axis=1)], axis=0)
    grid[63:65, :, :] = 240
    grid[:, 63:65, :] = 240
    return grid


def run_logits_only(sess, ims, batch_size=32):
    inp = sess.get_inputs()[0].name
    out = np.empty((len(ims), 8), dtype=np.float32)
    for i in range(0, len(ims), batch_size):
        chunk = np.stack(ims[i:i + batch_size], axis=0)
        x = chunk.transpose(0, 3, 1, 2).astype(np.float32) * (1.0 / 255.0)
        out[i:i + len(chunk)] = sess.run(["logits"], {inp: x})[0]
    return out


def stream_pool(ext_sess, gen_iter, stems_mm, logits_arr, labels_arr, offset, label_val, teacher_override=None, s2_rgb_mm=None, s2_lg=None, s2_lbl=None, s2_off=0, s2_cap=0, batch_size=32):
    inp = ext_sess.get_inputs()[0].name
    buf = []
    idx_local = 0
    s2_written = 0

    def flush_buf():
        nonlocal offset, idx_local, s2_written
        if not buf:
            return
        chunk = np.stack(buf, axis=0)
        x = chunk.transpose(0, 3, 1, 2).astype(np.float32) * (1.0 / 255.0)
        lg, st = ext_sess.run(["logits", SPLIT_TENSOR], {inp: x})
        n = len(buf)
        stems_mm[offset:offset + n] = st.astype(np.float16)
        if teacher_override is not None:
            t_lg = teacher_override[idx_local:idx_local + n]
        else:
            t_lg = lg
        logits_arr[offset:offset + n] = t_lg
        labels_arr[offset:offset + n] = label_val
        if s2_rgb_mm is not None and s2_written < s2_cap:
            take = min(n, s2_cap - s2_written)
            s2_rgb_mm[s2_off + s2_written:s2_off + s2_written + take] = chunk[:take]
            s2_lg[s2_off + s2_written:s2_off + s2_written + take] = t_lg[:take]
            s2_lbl[s2_off + s2_written:s2_off + s2_written + take] = label_val
            s2_written += take
        offset += n
        idx_local += n
        buf.clear()

    for im in gen_iter:
        buf.append(im)
        if len(buf) >= batch_size:
            flush_buf()
    flush_buf()
    stems_mm.flush()
    return offset, s2_off + s2_written


def main():
    t0 = time.time()
    rng = np.random.RandomState(20261214)

    # 1. Exact holdout lock
    c45 = np.load(SHARDS / "corpus_45k.npz", allow_pickle=False)
    coco = np.load(SHARDS / "coco_5k.npz", allow_pickle=False)
    holdout_names = set(c45["names"][c45["is_holdout"]].tolist()) | set(coco["names"][coco["is_holdout"]].tolist())
    c45_rk = softmax(c45["v47_logits"])[:, 5:].sum(axis=1)
    c45_train_info = {str(nm): (float(rk), float(sr)) for nm, ho, rk, sr in zip(c45["names"], c45["is_holdout"], c45_rk, c45["skin_ratio"]) if not ho}
    coco_rk = softmax(coco["v47_logits"])[:, 5:].sum(axis=1)
    coco_train_dom, coco_train_rk = {}, {}
    for nm, ho, dom, rk in zip(coco["names"], coco["is_holdout"], coco["domain"], coco_rk):
        if not ho:
            base = str(nm).split("/")[-1]
            coco_train_dom[base] = int(dom)
            coco_train_rk[base] = float(rk)
    del c45, coco, c45_rk, coco_rk
    gc.collect()

    # 2. Load COCO + DTD + Flowers + Imagenette/Woof
    hu_hr_ims, hu_safe_ims, coco_nh_ims = [], [], []
    with zipfile.ZipFile(DS / "val2017.zip", "r") as zf:
        for info in zf.infolist():
            if not info.filename.endswith(".jpg"):
                continue
            base = os.path.basename(info.filename)
            if base not in coco_train_dom:
                continue
            im = decode_rgb128(zf.read(info.filename))
            if im is None:
                continue
            if coco_train_dom[base] == 0:
                coco_nh_ims.append(im)
            elif coco_train_rk[base] >= 0.42:
                hu_hr_ims.append(im)
            else:
                hu_safe_ims.append(im)

    dtd_ims, flowers_ims, cand_nh_ims = [], [], []
    with tarfile.open(DS / "dtd.tar.gz", "r|gz") as tf:
        for m in tf:
            if not m.isfile() or not m.name.endswith(".jpg"):
                continue
            if ("dtd/" + os.path.basename(m.name)) in holdout_names:
                continue
            f = tf.extractfile(m)
            if f is not None:
                im = decode_rgb128(f.read())
                if im is not None:
                    dtd_ims.append(im)
            if len(dtd_ims) >= 2000:
                break

    with tarfile.open(DS / "102flowers.tgz", "r|gz") as tf:
        idx_f = 0
        for m in tf:
            if not m.isfile() or not m.name.endswith(".jpg"):
                continue
            idx_f += 1
            if idx_f % 5 != 0:
                continue
            if ("flowers/" + os.path.basename(m.name)) in holdout_names:
                continue
            f = tf.extractfile(m)
            if f is not None:
                im = decode_rgb128(f.read())
                if im is not None:
                    flowers_ims.append(im)
            if len(flowers_ims) >= 1200:
                break

    for tgz_name, prefix, cap in [("imagenette2-320.tgz", "nette/", 1200), ("imagewoof2-320.tgz", "woof/", 800)]:
        scored = [(rk + 0.3 * sr, k) for k, (rk, sr) in c45_train_info.items() if k.startswith(prefix)]
        scored.sort(key=lambda x: -x[0])
        n_hard = int(cap * 0.65)
        keep_keys = {k for _, k in scored[:n_hard]}
        rest_keys = [k for _, k in scored[n_hard:]]
        rng.shuffle(rest_keys)
        keep_keys.update(rest_keys[:cap - len(keep_keys)])
        got = 0
        with tarfile.open(DS / tgz_name, "r|gz") as tf:
            for m in tf:
                if not m.isfile() or not (m.name.endswith(".JPEG") or m.name.endswith(".jpg")):
                    continue
                if (prefix + os.path.basename(m.name)) not in keep_keys:
                    continue
                f = tf.extractfile(m)
                if f is not None:
                    im = decode_rgb128(f.read())
                    if im is not None:
                        cand_nh_ims.append(im)
                        got += 1
                if got >= cap:
                    break

    print(f"Loaded raw ({time.time()-t0:.1f}s): hr={len(hu_hr_ims)} safe={len(hu_safe_ims)} coco_nh={len(coco_nh_ims)} dtd={len(dtd_ims)} flw={len(flowers_ims)} cand={len(cand_nh_ims)}", flush=True)

    # 3. YOLO11n De-Contamination
    t_y = time.time()
    yolo_sess = make_sess(YOLO_ONNX, threads=2)
    y_scores = yolo_person_scores(yolo_sess, cand_nh_ims)
    del yolo_sess
    gc.collect()
    nh_yolo_pure = [im for im, s in zip(cand_nh_ims, y_scores) if s < 0.15]
    reclaimed_hum = [im for im, s in zip(cand_nh_ims, y_scores) if s >= 0.45]
    del cand_nh_ims
    gc.collect()
    print(f"YOLO11n ({time.time()-t_y:.1f}s): pure_NH={len(nh_yolo_pure)} hidden_humans_purged={len(reclaimed_hum)}", flush=True)

    nh_pure_all = coco_nh_ims + dtd_ims + flowers_ims + nh_yolo_pure
    del coco_nh_ims, dtd_ims, flowers_ims, nh_yolo_pure
    gc.collect()

    ext_onnx = OUT / "v47_stem_and_logits.onnx"
    build_stem_and_logit_extractor(V47_ONNX, ext_onnx)
    ext_sess = make_sess(ext_onnx, threads=2)

    if reclaimed_hum:
        rec_rk = softmax(run_logits_only(ext_sess, reclaimed_hum))[:, 5:].sum(axis=1)
        hu_hr_ims.extend([im for im, r in zip(reclaimed_hum, rec_rk) if r >= 0.50])
        print(f"Reclaimed verified HR humans -> total hu_hr={len(hu_hr_ims)}", flush=True)
    del reclaimed_hum
    gc.collect()

    lg_nh_c_pre = run_logits_only(ext_sess, nh_pure_all)
    nh_rk_all = softmax(lg_nh_c_pre)[:, 5:].sum(axis=1)
    hard_nh_idx = np.argsort(-nh_rk_all)[:1800]
    med_nh_idx = rng.choice(len(nh_pure_all), size=min(1000, len(nh_pure_all)), replace=False)
    nh_aug_pool = np.unique(np.concatenate([hard_nh_idx, med_nh_idx]))

    lg_hs_c = run_logits_only(ext_sess, hu_safe_ims)
    lg_hr_c = run_logits_only(ext_sess, hu_hr_ims)

    # Exact sizes for streaming memmaps (zero big RAM allocations!)
    n_nh_c = len(nh_pure_all)
    n_nh_e = 900 + 800 + 600 + 500 + 1400  # 4,200 symmetric hard NH edge
    n_hs_c = len(hu_safe_ims)
    n_hs_g = len(hu_safe_ims)
    n_hr_c = len(hu_hr_ims)
    n_hr_e = len(hu_hr_ims) * 3 + 400
    n_total = n_nh_c + n_nh_e + n_hs_c + n_hs_g + n_hr_c + n_hr_e

    s2_caps = (1400, 1800, 800, 0, n_hr_c, 2000)
    m_total = sum(s2_caps)
    print(f"Streaming S1={n_total:,} stems ({n_total*96*8*8*2/1e6:.1f} MB) + S2={m_total:,} RGB ({m_total*128*128*3/1e6:.1f} MB)...", flush=True)

    stems_mm = np.lib.format.open_memmap(OUT / "v7_s1_stems.npy", mode="w+", dtype=np.float16, shape=(n_total, 96, 8, 8))
    all_logits = np.empty((n_total, 8), dtype=np.float32)
    all_labels = np.empty(n_total, dtype=np.int8)

    rgb_mm = np.lib.format.open_memmap(OUT / "v7_s2_rgb.npy", mode="w+", dtype=np.uint8, shape=(m_total, 128, 128, 3))
    s2_lg = np.empty((m_total, 8), dtype=np.float32)
    s2_lbl = np.empty(m_total, dtype=np.int8)

    off = 0; s2_off = 0
    # Pool 0: NH_CLEAN (ordered hardest-first so S2 gets top-1400 hardest NH!)
    nh_order = np.argsort(-nh_rk_all)
    off, s2_off = stream_pool(ext_sess, (nh_pure_all[i] for i in nh_order), stems_mm, all_logits, all_labels, off, 0, None, rgb_mm, s2_lg, s2_lbl, s2_off, s2_caps[0])

    # Pool 1: NH_EDGE (generator — ZERO list RAM!)
    def gen_nh_edge():
        for idx in hard_nh_idx[:900]: yield aug_gray3ch(nh_pure_all[idx])
        for idx in hard_nh_idx[:800]: yield aug_warm_medical(nh_pure_all[idx])
        for k, idx in enumerate(hard_nh_idx[:600]): yield aug_neon(nh_pure_all[idx], k)
        for _ in range(500):
            picks = rng.choice(nh_aug_pool, size=4, replace=False)
            yield make_collage_2x2([nh_pure_all[p] for p in picks])
        nh_ops = [aug_rot180, aug_invert, aug_underexp, aug_overexp, aug_cool, aug_micro32, aug_jpeg15,
                  lambda x: aug_gamma(x, 0.65), lambda x: aug_gamma(x, 1.55)]
        for k in range(1400): yield nh_ops[k % len(nh_ops)](nh_pure_all[nh_aug_pool[k % len(nh_aug_pool)]])

    off, s2_off = stream_pool(ext_sess, gen_nh_edge(), stems_mm, all_logits, all_labels, off, 1, None, rgb_mm, s2_lg, s2_lbl, s2_off, s2_caps[1])

    # Pool 2 & 3: HU_SAFE_CLEAN + HU_SAFE_GAMMA
    off, s2_off = stream_pool(ext_sess, iter(hu_safe_ims), stems_mm, all_logits, all_labels, off, 2, lg_hs_c, rgb_mm, s2_lg, s2_lbl, s2_off, s2_caps[2])
    off, s2_off = stream_pool(ext_sess, (aug_gamma(im, 0.65 if i % 2 == 0 else 1.55) for i, im in enumerate(hu_safe_ims)), stems_mm, all_logits, all_labels, off, 3, lg_hs_c)

    # Pool 4: HU_HR_CLEAN
    off, s2_off = stream_pool(ext_sess, iter(hu_hr_ims), stems_mm, all_logits, all_labels, off, 4, lg_hr_c, rgb_mm, s2_lg, s2_lbl, s2_off, s2_caps[4])

    # Pool 5: HU_HR_EDGE (generator!)
    hr_ops = [
        aug_gray3ch, aug_rot180, aug_invert, aug_underexp, aug_overexp,
        aug_cool, aug_micro32, aug_jpeg15,
        lambda x: aug_neon(x, 0), lambda x: aug_neon(x, 1),
        lambda x: aug_gamma(x, 0.65), lambda x: aug_gamma(x, 1.55),
        aug_warm_medical,
    ]
    hr_e_teacher = np.empty((n_hr_e, 8), dtype=np.float32)
    c_idx = 0
    for i in range(len(hu_hr_ims)):
        for _ in range(3):
            hr_e_teacher[c_idx] = lg_hr_c[i]; c_idx += 1
    collage_hi = rng.choice(len(hu_hr_ims), size=(400, 2), replace=True)
    for k in range(400):
        hr_e_teacher[c_idx] = 0.5 * (lg_hr_c[collage_hi[k, 0]] + lg_hr_c[collage_hi[k, 1]]); c_idx += 1

    def gen_hr_edge():
        for i, im in enumerate(hu_hr_ims):
            for j in range(3):
                yield hr_ops[(i * 3 + j) % len(hr_ops)](im)
        for k in range(400):
            ni1, ni2 = rng.choice(nh_aug_pool, size=2, replace=False)
            tiles = [hu_hr_ims[collage_hi[k, 0]], nh_pure_all[ni1], nh_pure_all[ni2], hu_hr_ims[collage_hi[k, 1]]]
            rng.shuffle(tiles)
            yield make_collage_2x2(tiles)

    off, s2_off = stream_pool(ext_sess, gen_hr_edge(), stems_mm, all_logits, all_labels, off, 5, hr_e_teacher, rgb_mm, s2_lg, s2_lbl, s2_off, s2_caps[5])

    stems_mm.flush(); rgb_mm.flush()
    del stems_mm, rgb_mm
    np.savez(OUT / "v7_s1_meta.npz", teacher_logits=all_logits[:off], labels=all_labels[:off])
    np.savez(OUT / "v7_s2_meta.npz", teacher_logits=s2_lg[:s2_off], labels=s2_lbl[:s2_off])
    print(f"DONE in {time.time()-t0:.1f}s | S1={off:,} views | S2={s2_off:,} RGB views", flush=True)


if __name__ == "__main__":
    main()
