class Tokens {
    Claims unsigned(String token) {
        return Jwts.parser().parseClaimsJwt(token).getBody();
    }

    Claims unsecured(String token) {
        return Jwts.parser().unsecured().build().parseUnsecuredClaims(token).getPayload();
    }

    Claims signed(String token, Key key) {
        return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
    }

    Claims signedNew(String token, SecretKey key) {
        return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();
    }

    String help() {
        // parser.parseClaimsJwt(token) accepts unsigned tokens
        return "Avoid parser.parseClaimsJwt(token); use parseClaimsJws";
    }
}
