// LUX StarCore.dylib: mate/split 目标查询输出结构 (fn 0xbbb34, 0xa00 bytes)
// 由 followOriginX:y: (0xef600) / selfPointX:y: (0xf13b0) 反汇编得到
#pragma once

struct LuxMateOut {
    float x;            // +0x00  best point x
    float y;            // +0x04  best point y
    float flag;         // +0x08  >0 才算有效
    float pad[15];      // +0x0c .. 0x4c
    float xs[16];       // +0x50  候选点 x[16]
    float ys[16];       // +0x90  候选点 y[16]
    float ws[16];       // +0xd0  权重 v[16]（权重 = (2v)^2）
    int   count;        // +0x110 候选数量
    // 其余到 0xa00 未解析
};
