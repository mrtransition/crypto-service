package com.example.cryptoservice.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

@Data
@AllArgsConstructor
public class RandomResponse {

    private int length;
    private String base64;
    private String hex;
}
