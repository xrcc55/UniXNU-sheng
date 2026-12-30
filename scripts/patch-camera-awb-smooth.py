#!/usr/bin/env python3
"""Experimental: smooth QcomCamera AE/AWB gains across frames (3:1 previous:new) to reduce color flicker."""
from pathlib import Path

p = Path(__file__).resolve().parent.parent / 'drivers/QcomCamera/src/QcomCamIsp.c'
s = p.read_text()
if 'qcom_awb_prev_gain_r' not in s:
    anchor = 'static void compute_ae_awb_gains('
    assert s.count(anchor) == 1
    i = s.index(anchor)
    g = ('static uint32_t qcom_awb_prev_gain_r = 256U, qcom_awb_prev_gain_g = 256U, '
         'qcom_awb_prev_gain_b = 256U;\n')
    s = s[:i] + g + s[i:]
    old = ('    *out_gain_r = gain_r;\n'
           '    *out_gain_g = gain_g;\n'
           '    *out_gain_b = gain_b;\n')
    new = ('    gain_r = (qcom_awb_prev_gain_r * 3U + gain_r + 2U) >> 2;\n'
           '    gain_g = (qcom_awb_prev_gain_g * 3U + gain_g + 2U) >> 2;\n'
           '    gain_b = (qcom_awb_prev_gain_b * 3U + gain_b + 2U) >> 2;\n'
           '    qcom_awb_prev_gain_r = gain_r;\n'
           '    qcom_awb_prev_gain_g = gain_g;\n'
           '    qcom_awb_prev_gain_b = gain_b;\n'
           '    *out_gain_r = gain_r;\n'
           '    *out_gain_g = gain_g;\n'
           '    *out_gain_b = gain_b;\n')
    assert s.count(old) == 1, s.count(old)
    s = s.replace(old, new, 1)
    p.write_text(s)
    print('CAMERA_AWB_SMOOTH3_PATCHED')
else:
    print('CAMERA_AWB_SMOOTH3_ALREADY_PATCHED')
