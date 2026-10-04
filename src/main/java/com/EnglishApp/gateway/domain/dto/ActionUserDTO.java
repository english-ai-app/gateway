package com.EnglishApp.gateway.domain.dto;

import java.util.List;

public record ActionUserDTO(
        Long id,
        String username,
        List<String> roles,
        String staffCode,
        String ipAddress,
        String systemType,
        String tenant
) {
}
