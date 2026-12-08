package com.example.cryptoservice.crypto;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Security;

/**
 * BouncyCastle Provider 注册。SM2/SM3/SM4、SHA-3、Ed25519、ChaCha20-Poly1305、Argon2 等依赖 BC。
 */
public final class CryptoProviders {

    public static final String BC = "BC";

    static {
        if (Security.getProvider(BC) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private CryptoProviders() {
    }

    public static void ensureInstalled() {
        // 触发静态初始化
    }
}
