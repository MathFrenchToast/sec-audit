public class SecurityConfig {
    void configureCors(CorsRegistry registry) {
        registry.addMapping("/**").allowedOrigins("*").allowCredentials(true);
    }

    void configureHttp(HttpSecurity http) throws Exception {
        http.csrf().disable();
    }

    Object parse(JwtParser parser, String token) {
        return parser.parseClaimsJwt(token);
    }
}
