# -*- coding: utf-8 -*-
"""生成 exe 图标：pt_server/assets/easerv.ico

绘制逻辑与托盘图标（easerv_tray_server.make_icon）保持一致，
用 4 倍超采样再缩放，避免小尺寸锯齿。
"""

import os

from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
ASSETS_DIR = os.path.join(os.path.dirname(HERE), "assets")
ICO_PATH = os.path.join(ASSETS_DIR, "easerv.ico")
PNG_PATH = os.path.join(ASSETS_DIR, "easerv.png")
SIZES = [16, 24, 32, 48, 64, 128, 256]
COLOR = (24, 160, 88, 255)


def draw(size=256, supersample=4):
    """画一个绿色圆形 + 白色对勾，返回 RGBA 图像。"""
    big = size * supersample
    scale = big / 64.0
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    pad = max(1, int(round(3 * scale)))
    d.ellipse((pad, pad, big - pad - 1, big - pad - 1), fill=COLOR)
    points = [(18 * scale, 33 * scale),
              (28 * scale, 44 * scale),
              (46 * scale, 22 * scale)]
    d.line(points, fill=(255, 255, 255, 255),
           width=max(1, int(round(6 * scale))), joint="curve")
    return img.resize((size, size), Image.LANCZOS)


def main():
    os.makedirs(ASSETS_DIR, exist_ok=True)
    base = draw(256)
    base.save(ICO_PATH, format="ICO", sizes=[(s, s) for s in SIZES])
    base.save(PNG_PATH, format="PNG")
    print("已生成图标：", ICO_PATH)
    print("包含尺寸：", ", ".join(f"{s}x{s}" for s in SIZES))


if __name__ == "__main__":
    main()
