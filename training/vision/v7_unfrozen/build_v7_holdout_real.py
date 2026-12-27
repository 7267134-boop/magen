#!/usr/bin/env python3
"""
Builds a 100% real-image Locked Holdout Vault (v7_holdout_real.npz) from the exact
locked holdout splits of COCO val2017, DTD Textures, Flowers-102, and Imagenette/ImageWoof,
plus 10 real edge-case transforms on holdout High-Risk Humans and Hard Non-Humans.
Allows true end-to-end ONNX inference evaluation of unfrozen backbones in ~2.5s!
"""
import gc, os, tarfile, time, zipfile
from pathlib import Path
import cv2
import numpy as np
import onnxruntime as ort

ROOT = Path("/working_dir/c_f1481b96df7d353b")
DS = ROOT / "work/datasets"
SHARDS = ROOT / "work/train_v6/shards"
YOLO_ONNX = ROOT / "work/train_v6/models/yolo11n_person1c_roi_320_int8.onnx"
OUT = ROOT / "work/train_v7/cache"

def softmax(x):
    e = np.exp(x - np.max(x, axis=-1, keepdims=True))
    return e / np.sum(e, axis=-1, keepdims=True)

def decode_rgb128(raw):
    arr = np.frombuffer(raw, dtype=np.uint8)
    bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if bgr is None or bgr.size == 0:
        return None
    return cv2.resize(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB), (128, 128), interpolation=cv2.INTER_AREA)

def aug_gray3ch(im):
    g = cv2.cvtColor(im, cv2.COLOR_RGB2GRAY)
    return np.stack([g, g, g], axis=-1)

def aug_rot180(im): return np.ascontiguousarray(im[::-1, ::-1, :])
def aug_invert(im): return (255 - im).astype(np.uint8)
def aug_underexp(im): return np.clip(im.astype(np.float32) * 0.42, 0, 255).astype(np.uint8)
def aug_overexp(im): return np.clip(im.astype(np.float32) * 1.48 + 25.0, 0, 255).astype(np.uint8)
def aug_cool(im):
    z = im.astype(np.float32); z[:,:,0] *= 0.78; z[:,:,2] *= 1.26
    return np.clip(z, 0, 255).astype(np.uint8)
def aug_warm(im):
    z = im.astype(np.float32); z[:,:,0] *= 1.18; z[:,:,2] *= 0.82
    return np.clip(z, 0, 255).astype(np.uint8)
def aug_micro32(im):
    return cv2.resize(cv2.resize(im, (32, 32), interpolation=cv2.INTER_AREA), (128, 128), interpolation=cv2.INTER_LINEAR)
def aug_jpeg12(im):
    ok, enc = cv2.imencode(".jpg", cv2.cvtColor(im, cv2.COLOR_RGB2BGR), [int(cv2.IMWRITE_JPEG_QUALITY), 12])
    return cv2.cvtColor(cv2.imdecode(enc, cv2.IMREAD_COLOR), cv2.COLOR_BGR2RGB) if ok else im
def aug_neon(im):
    z = im.astype(np.float32); z[:,:,0] *= 1.30; z[:,:,1] *= 0.65; z[:,:,2] *= 1.30
    return np.clip(z, 0, 255).astype(np.uint8)

def main():
    t0 = time.time()
    c45 = np.load(SHARDS / "corpus_45k.npz", allow_pickle=False)
    coco = np.load(SHARDS / "coco_5k.npz", allow_pickle=False)

    # Exact holdout keys
    coco_rk = softmax(coco["v47_logits"])[:, 5:].sum(axis=1)
    coco_h = {}
    for nm, ho, dom, rk in zip(coco["names"], coco["is_holdout"], coco["domain"], coco_rk):
        if ho:
            coco_h[str(nm).split("/")[-1]] = (int(dom), float(rk))

    dtd_h = {str(nm).split("/")[-1] for nm, ho in zip(c45["names"], c45["is_holdout"]) if ho and str(nm).startswith("dtd/")}
    flw_h = {str(nm).split("/")[-1] for nm, ho in zip(c45["names"], c45["is_holdout"]) if ho and str(nm).startswith("flowers/")}
    nette_h = {str(nm).split("/")[-1] for nm, ho in zip(c45["names"], c45["is_holdout"]) if ho and str(nm).startswith("nette/")}

    # Groups: 0=COCO_NH, 1=DTD_NH, 2=FLOWERS_NH, 3=NETTE_YOLO_PURE_NH, 4=HU_SAFE, 5=HU_HR_CLEAN, 6=HU_HR_EDGE, 7=NH_EDGE
    rgb_list, grp_list = [], []
    hu_hr_hold, nh_hold_for_edge = [], []

    with zipfile.ZipFile(DS / "val2017.zip", "r") as zf:
        for info in zf.infolist():
            if not info.filename.endswith(".jpg"): continue
            base = os.path.basename(info.filename)
            if base not in coco_h: continue
            im = decode_rgb128(zf.read(info.filename))
            if im is None: continue
            dom, rk = coco_h[base]
            if dom == 0:
                rgb_list.append(im); grp_list.append(0)
                if len(nh_hold_for_edge) < 120: nh_hold_for_edge.append(im)
            elif rk >= 0.42:
                rgb_list.append(im); grp_list.append(5)
                hu_hr_hold.append(im)
            else:
                rgb_list.append(im); grp_list.append(4)

    with tarfile.open(DS / "dtd.tar.gz", "r|gz") as tf:
        n = 0
        for m in tf:
            if not m.isfile() or not m.name.endswith(".jpg"): continue
            if os.path.basename(m.name) not in dtd_h: continue
            f = tf.extractfile(m)
            if f is not None:
                im = decode_rgb128(f.read())
                if im is not None:
                    rgb_list.append(im); grp_list.append(1); n += 1
                    if len(nh_hold_for_edge) < 200: nh_hold_for_edge.append(im)
            if n >= 500: break

    with tarfile.open(DS / "102flowers.tgz", "r|gz") as tf:
        n = 0
        for m in tf:
            if not m.isfile() or not m.name.endswith(".jpg"): continue
            if os.path.basename(m.name) not in flw_h: continue
            f = tf.extractfile(m)
            if f is not None:
                im = decode_rgb128(f.read())
                if im is not None:
                    rgb_list.append(im); grp_list.append(2); n += 1
            if n >= 400: break

    # 300 Imagenette holdout verified pure NH via YOLO11n
    nette_cand = []
    with tarfile.open(DS / "imagenette2-320.tgz", "r|gz") as tf:
        for m in tf:
            if not m.isfile() or not (m.name.endswith(".JPEG") or m.name.endswith(".jpg")): continue
            if os.path.basename(m.name) not in nette_h: continue
            f = tf.extractfile(m)
            if f is not None:
                im = decode_rgb128(f.read())
                if im is not None: nette_cand.append(im)
            if len(nette_cand) >= 350: break

    so = ort.SessionOptions(); so.intra_op_num_threads = 2
    ysess = ort.InferenceSession(str(YOLO_ONNX), so, providers=["CPUExecutionProvider"])
    yinp = ysess.get_inputs()[0].name; yout = ysess.get_outputs()[0].name
    x = np.empty((1, 3, 320, 320), dtype=np.float32)
    n_npure = 0
    for im in nette_cand:
        x[0] = cv2.resize(im, (320, 320)).transpose(2, 0, 1) * (1.0 / 255.0)
        o = ysess.run([yout], {yinp: x})[0]
        if float(o[0, 4, :].max()) < 0.15:
            rgb_list.append(im); grp_list.append(3); n_npure += 1
    del ysess

    # 10 real edge attacks on holdout High-Risk Humans (grp 6) + symmetric NH edge (grp 7)
    ops = [aug_gray3ch, aug_rot180, aug_invert, aug_underexp, aug_overexp, aug_cool, aug_warm, aug_micro32, aug_jpeg12, aug_neon]
    for i, im in enumerate(hu_hr_hold):
        for j in range(4):
            rgb_list.append(ops[(i * 4 + j) % len(ops)](im)); grp_list.append(6)
    for i, im in enumerate(nh_hold_for_edge):
        for j in range(3):
            rgb_list.append(ops[(i * 3 + j) % len(ops)](im)); grp_list.append(7)

    rgb_arr = np.stack(rgb_list, axis=0)
    grp_arr = np.array(grp_list, dtype=np.int8)
    np.savez(OUT / "v7_holdout_real.npz", rgb=rgb_arr, group=grp_arr)
    counts = {g: int(np.sum(grp_arr == g)) for g in range(8)}
    print(f"Saved v7_holdout_real.npz in {time.time()-t0:.1f}s | N={len(grp_arr):,} | counts={counts}", flush=True)

if __name__ == "__main__":
    main()
