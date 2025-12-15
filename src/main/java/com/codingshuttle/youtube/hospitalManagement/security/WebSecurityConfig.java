package com.codingshuttle.youtube.hospitalManagement.security;

import com.codingshuttle.youtube.hospitalManagement.entity.type.PermissionType;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.catalina.util.SessionConfig;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.io.IOException;

import static com.codingshuttle.youtube.hospitalManagement.entity.type.PermissionType.APPOINTMENT_DELETE;
import static com.codingshuttle.youtube.hospitalManagement.entity.type.PermissionType.USER_MANAGE;

@Configuration
@RequiredArgsConstructor
@Slf4j
@EnableMethodSecurity
public class WebSecurityConfig {

    private final JwtAuthFilter jwtAuthFilter;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity httpSecurity, HttpServletResponse httpServletResponse, HttpServletRequest httpServletRequest, OAuth2SuccessHandler oAuth2SuccessHandler, HandlerExceptionResolver handlerExceptionResolver) throws Exception {
        httpSecurity
                .csrf(csrfConfig -> csrfConfig.disable())
                .sessionManagement(sessionConfig -> sessionConfig.sessionCreationPolicy(SessionCreationPolicy.STATELESS) )
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/public/**" , "/auth/**").permitAll()
                        .requestMatchers(HttpMethod.DELETE, "/admin/**").hasAnyRole(APPOINTMENT_DELETE.name(), USER_MANAGE.name())
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .requestMatchers("/doctors/**").hasAnyRole("ADMIN" , "DOCTOR")
                        .anyRequest().authenticated()
                )
                .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class);
                httpSecurity.oauth2Login(oAuth2 -> oAuth2.failureHandler(
                (request, response, exception) -> {
                    log.error("OAuth2 error: {}", exception.getMessage());
                    handlerExceptionResolver.resolveException(request, response, null, exception);
                })
                        .successHandler(oAuth2SuccessHandler)
                )
                        .exceptionHandling(exceptionHandlingConfigurer ->
                                exceptionHandlingConfigurer.accessDeniedHandler((request, response, accessDeniedException) ->
                                    handlerExceptionResolver.resolveException(request, response, null, accessDeniedException)
                                )
                        );
//                .formLogin(Customizer.withDefaults());

        return httpSecurity.build();
    }

}
