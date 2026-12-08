package com.example.cryptoservice.common;

/**
 * 业务异常。所有由调用方参数或密码学操作导致的错误均以 400 返回。
 */
public class CryptoException extends RuntimeException {

    public CryptoException(String message) {
        super(message);
    }

    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
