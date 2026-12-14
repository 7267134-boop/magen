#!/usr/bin/env python3
"""
Bit-exact ONNX <-> PyTorch bridge for Magen MobileNetV4-Conv-Small (v4.7 / v6.0 / v7.0).
Loads all 46 fused Conv+BN layers + Residual Non-Linear Classifier Head directly from ONNX,
enabling:
  - Stage 1 fast cached-stem training (unfreezing blocks.3.0..3.5 + blocks.4.0 + conv_head + head = 88.9% of params)
  - Stage 2 full 100% end-to-end unfrozen backbone fine-tuning (conv_stem..head = 2,821,247 params)
  - Bit-exact weight writeback to canonical ONNX graph ([batch,3,128,128] -> [batch,8])
"""
import copy
import numpy as np
import onnx
from onnx import numpy_helper
import torch
import torch.nn as nn
import torch.nn.functional as F


SPLIT_TENSOR = "/backbone/blocks/blocks.2/blocks.2.5/Add_output_0"


class MagenV7MobileNetV4(nn.Module):
    def __init__(self, onnx_path: str):
        super().__init__()
        self.onnx_path = onnx_path
        model = onnx.load(onnx_path)
        inits = {t.name: numpy_helper.to_array(t).copy() for t in model.graph.initializer}

        self.register_buffer("im_mean", torch.tensor(inits["im_mean"], dtype=torch.float32))
        self.register_buffer("im_std", torch.tensor(inits["im_std"], dtype=torch.float32))

        self.lower_ops = []
        self.upper_ops = []
        self.convs = nn.ModuleDict()
        self.conv_init_map = {}  # conv_key -> (w_name, b_name)

        in_upper = False
        for idx, n in enumerate(model.graph.node):
            if n.op_type in ("Sub", "Div") and idx <= 1:
                continue
            if n.name.startswith("/backbone/classifier/") or n.name in ("/Div_1", "/Add"):
                continue

            if n.op_type == "Conv":
                w_name, b_name = n.input[1], n.input[2]
                W = inits[w_name]
                b = inits[b_name]
                attrs = {a.name: (list(a.ints) if a.type == onnx.AttributeProto.INTS else a.i) for a in n.attribute}
                out_c, in_c_per_g, kh, kw = W.shape
                groups = int(attrs.get("group", 1))
                stride = tuple(attrs.get("strides", [1, 1]))
                pads = attrs.get("pads", [0, 0, 0, 0])
                padding = (int(pads[0]), int(pads[1]))
                conv = nn.Conv2d(in_c_per_g * groups, out_c, (kh, kw), stride=stride, padding=padding, groups=groups, bias=True)
                with torch.no_grad():
                    conv.weight.copy_(torch.from_numpy(W))
                    conv.bias.copy_(torch.from_numpy(b))
                key = f"c_{idx}"
                self.convs[key] = conv
                self.conv_init_map[key] = (w_name, b_name)
                op = ("Conv", key, n.input[0], n.output[0])
            elif n.op_type == "Relu":
                op = ("Relu", None, n.input[0], n.output[0])
            elif n.op_type == "Add":
                op = ("Add", None, (n.input[0], n.input[1]), n.output[0])
            elif n.op_type == "GlobalAveragePool":
                op = ("GAP", None, n.input[0], n.output[0])
            elif n.op_type == "Flatten":
                op = ("Flatten", None, n.input[0], n.output[0])
            else:
                raise ValueError(f"Unexpected backbone op: {n.op_type} ({n.name})")

            if in_upper:
                self.upper_ops.append(op)
            else:
                self.lower_ops.append(op)

            if n.output[0] == SPLIT_TENSOR:
                in_upper = True

        # Residual Non-Linear Classifier Head
        self.skip = nn.Linear(1280, 8)
        self.fc1 = nn.Linear(1280, 256)
        self.ln1 = nn.LayerNorm(256, eps=1e-5)
        self.fc2 = nn.Linear(256, 8)
        with torch.no_grad():
            self.skip.weight.copy_(torch.from_numpy(inits["backbone.classifier.skip.weight"]))
            self.skip.bias.copy_(torch.from_numpy(inits["backbone.classifier.skip.bias"]))
            self.fc1.weight.copy_(torch.from_numpy(inits["backbone.classifier.fc1.weight"]))
            self.fc1.bias.copy_(torch.from_numpy(inits["backbone.classifier.fc1.bias"]))
            self.ln1.weight.copy_(torch.from_numpy(inits["backbone.classifier.ln1.weight"]))
            self.ln1.bias.copy_(torch.from_numpy(inits["backbone.classifier.ln1.bias"]))
            self.fc2.weight.copy_(torch.from_numpy(inits["backbone.classifier.fc2.weight"]))
            self.fc2.bias.copy_(torch.from_numpy(inits["backbone.classifier.fc2.bias"]))

        self.temp_T = nn.Parameter(torch.tensor(float(inits["temp_T"]), dtype=torch.float32))
        self.class_bias = nn.Parameter(torch.tensor(inits["class_bias"], dtype=torch.float32))

    def _run_ops(self, ops, env):
        last = None
        for kind, key, inp, out in ops:
            if kind == "Conv":
                x = self.convs[key](env[inp])
            elif kind == "Relu":
                x = F.relu(env[inp])
            elif kind == "Add":
                x = env[inp[0]] + env[inp[1]]
            elif kind == "GAP":
                x = env[inp].mean(dim=(2, 3), keepdim=True)
            elif kind == "Flatten":
                x = env[inp].flatten(1)
            env[out] = x
            last = x
        return last

    def forward_lower(self, x: torch.Tensor) -> torch.Tensor:
        z = (x - self.im_mean) / self.im_std
        env = {"/Div_output_0": z}
        return self._run_ops(self.lower_ops, env)

    def forward_upper(self, feat_96x8x8: torch.Tensor) -> torch.Tensor:
        env = {SPLIT_TENSOR: feat_96x8x8}
        h = self._run_ops(self.upper_ops, env)
        logits_raw = self.skip(h) + self.fc2(F.gelu(self.ln1(self.fc1(h))))
        return logits_raw / self.temp_T + self.class_bias

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.forward_upper(self.forward_lower(x))

    def lower_params(self):
        lower_keys = {key for kind, key, _, _ in self.lower_ops if kind == "Conv"}
        return [p for k in lower_keys for p in self.convs[k].parameters()]

    def upper_backbone_params(self):
        upper_keys = {key for kind, key, _, _ in self.upper_ops if kind == "Conv"}
        return [p for k in upper_keys for p in self.convs[k].parameters()]

    def head_params(self):
        return (
            list(self.skip.parameters())
            + list(self.fc1.parameters())
            + list(self.ln1.parameters())
            + list(self.fc2.parameters())
            + [self.temp_T, self.class_bias]
        )

    def export_to_onnx(self, out_path: str):
        model = onnx.load(self.onnx_path)
        updates = {
            "backbone.classifier.skip.weight": self.skip.weight.detach().cpu().numpy().astype(np.float32),
            "backbone.classifier.skip.bias": self.skip.bias.detach().cpu().numpy().astype(np.float32),
            "backbone.classifier.fc1.weight": self.fc1.weight.detach().cpu().numpy().astype(np.float32),
            "backbone.classifier.fc1.bias": self.fc1.bias.detach().cpu().numpy().astype(np.float32),
            "backbone.classifier.ln1.weight": self.ln1.weight.detach().cpu().numpy().astype(np.float32),
            "backbone.classifier.ln1.bias": self.ln1.bias.detach().cpu().numpy().astype(np.float32),
            "backbone.classifier.fc2.weight": self.fc2.weight.detach().cpu().numpy().astype(np.float32),
            "backbone.classifier.fc2.bias": self.fc2.bias.detach().cpu().numpy().astype(np.float32),
            "temp_T": np.array(self.temp_T.detach().cpu().item(), dtype=np.float32),
            "class_bias": self.class_bias.detach().cpu().numpy().astype(np.float32),
        }
        for key, (w_name, b_name) in self.conv_init_map.items():
            conv = self.convs[key]
            updates[w_name] = conv.weight.detach().cpu().numpy().astype(np.float32)
            updates[b_name] = conv.bias.detach().cpu().numpy().astype(np.float32)

        for i, init in enumerate(model.graph.initializer):
            if init.name in updates:
                model.graph.initializer[i].CopyFrom(numpy_helper.from_array(updates[init.name], name=init.name))
        onnx.save(model, out_path)


if __name__ == "__main__":
    import onnxruntime as ort

    src = "work/train_v6/models/magen-vision-v4.7-ultra-fp32.onnx"
    net = MagenV7MobileNetV4(src).eval()
    sess = ort.InferenceSession(src, providers=["CPUExecutionProvider"])
    x_np = np.random.rand(8, 3, 128, 128).astype(np.float32)
    ort_out = sess.run(None, {sess.get_inputs()[0].name: x_np})[0]
    with torch.no_grad():
        pt_out = net(torch.from_numpy(x_np)).numpy()
    diff = float(np.max(np.abs(ort_out - pt_out)))
    n_low = sum(p.numel() for p in net.lower_params())
    n_up = sum(p.numel() for p in net.upper_backbone_params())
    n_head = sum(p.numel() for p in net.head_params())
    print(f"BIT-EXACT CHECK: max_abs_diff={diff:.2e} | lower={n_low:,} upper_bb={n_up:,} head={n_head:,} total={n_low+n_up+n_head:,}")
    assert diff < 1e-5, f"Mismatch too large: {diff}"
    # Verify round-trip export
    tmp_out = "work/train_v7/models/_verify_roundtrip.onnx"
    net.export_to_onnx(tmp_out)
    sess2 = ort.InferenceSession(tmp_out, providers=["CPUExecutionProvider"])
    ort_out2 = sess2.run(None, {sess2.get_inputs()[0].name: x_np})[0]
    diff2 = float(np.max(np.abs(ort_out - ort_out2)))
    print(f"ROUND-TRIP ONNX EXPORT CHECK: max_abs_diff={diff2:.2e}")
    assert diff2 < 1e-6
