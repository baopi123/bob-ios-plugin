// LUX StarCore.dylib: mate/split 目标查询输出结构 (fn 0xbbb34, 0xa00 bytes)
// 由 selfPointX:y: (0xf13b0) / mateAimX:y:r: (0xf0d30) / followOriginX:y: (0xef600) 反汇编得到
#pragma once

struct LuxMateOut {
    float x;            // +0x00  slot A: best point x (selfPoint)
    float y;            // +0x04
    float flag;         // +0x08  >0 有效
    float pad0[7];      // +0x0c
    float flag2;        // +0x24  >0 有效 (mateAim)
    float r;            // +0x28
    float x2;           // +0x2c
    float y2;           // +0x30
    float pad1[7];      // +0x34
    float xs[16];       // +0x50  候选点 x[16]
    float ys[16];       // +0x90  候选点 y[16]
    float ws[16];       // +0xd0  权重 v[16]（权重 = (2v)^2）
    int   count;        // +0x110 候选数量
    // 其余到 0xa00 未解析
};
