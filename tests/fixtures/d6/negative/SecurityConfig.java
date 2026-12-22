public class SecurityConfig {
    void configureCors(CorsRegistry registry) {
        registry.addMapping("/**").allowedOrigins("https://app.example.com").allowCredentials(true);
    }

    void configureHttp(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated());
    }

    Object parse(JwtParser parser, String token) {
        return parser.parseClaimsJws(token);
    }
}
