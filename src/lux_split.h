// LUX StarCore.dylib: _0xA00B0561 (分身/合球连发主类) ivar 布局 + 已还原算法摘要
// 由 computeLandingAim(0xea478) / mateSplitDirX:y:(0xe57b4) / mateLandingByVelocity(0xe2874)
//    / sampleTauWithSpeed:at:(0xeb324) / followOriginX:y: / selfPointX:y: / mateAimX:y:r: 反汇编得到
#pragma once

struct LuxSplitState {           // _0xA00B0561 关键字段（按反汇编引用偏移）
    unsigned char  pad0[0x78];
    float   dirX;                // +0x78  指向落点方向 x
    float   dirY;                // +0x7c
    unsigned char pad1[0x24];    // +0x80..0xa0
    unsigned char landingValid;  // +0xa1  1=落点有效
    unsigned char pad2[0x7e];    // +0xa2..0x11f
    float   cx;                  // +0x120 自己球质心 x
    float   cy;                  // +0x124
    float   pad3[1];             // +0x128
    float   landX;               // +0x12c 落点 x
    float   landY;               // +0x130 落点 y
    float   mateR;               // +0x134 队友最大球半径
    unsigned char pad4[0x1c];    // +0x138..0x153
    float   splitDirX;           // +0x154 mate 分裂方向 x（带缓存）
    float   splitDirY;           // +0x158
    unsigned char splitDirValid; // +0x15c
    unsigned char pad5[3];
    double  splitDirTs;          // +0x160 时间戳
    unsigned char pad6[8];
    int     splitDirCacheA;      // +0x168
    int     splitDirCacheB;      // +0x16c
    unsigned char byVelocity;    // +0x170
    unsigned char pad7[3];
    float   lastSpeed;           // +0x174 sampleTau 用
    double  lastTime;            // +0x178
};

// ---- 已还原算法摘要 ----
// computeLandingAim: 找 mate 最大球 → 质心 self centroid → 落点：
//   byVelocity 优先(mateLandingByVelocity)，否则 bestMate.x + dir*landingDistMul*bestMate.r
//   len>0.1f 时写 dirX/dirY = (landing - centroid)/len，landingValid=1
// mateLandingByVelocity: lx = avgVx*tau + avgX ; tau ∈ [0.03,1.5] 来自 sampleTauWithSpeed:at:
// mateSplitDirX:y: 方向 = mate 方向归一化，len>0.001f 才更新缓存，缓存 hold 由 0xe1d000+0xde8 控制
