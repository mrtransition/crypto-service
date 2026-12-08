package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class PasswordVerifyResponse {

    private boolean valid;
}
