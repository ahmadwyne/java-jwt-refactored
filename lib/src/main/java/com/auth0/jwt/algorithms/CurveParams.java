package com.auth0.jwt.algorithms;

enum CurveParams {
    P256(32), P384(48), P521(66);

    final int componentSize;

    CurveParams(int componentSize) {
        this.componentSize = componentSize;
    }
}
