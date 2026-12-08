package com.example.cryptoservice.dto;

import lombok.Data;

import javax.validation.constraints.Max;
import javax.validation.constraints.Min;

@Data
public class RandomRequest {

    @Min(1)
    @Max(1024)
    private int length = 16;
}
