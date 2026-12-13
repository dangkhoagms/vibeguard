package demo;

public class SecurityConfig {
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.csrf().disable().formLogin();
        return http.build();
    }
}
