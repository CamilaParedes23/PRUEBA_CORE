package com.banquito.core.security.service.impl;

import com.banquito.core.customers.model.Cliente;
import com.banquito.core.customers.repository.ClienteRepository;
import com.banquito.core.security.dto.api.CredencialWebResponse;
import com.banquito.core.security.enums.EstadoCredencialWebEnum;
import com.banquito.core.security.mapper.SeguridadMapper;
import com.banquito.core.security.model.CredencialWeb;
import com.banquito.core.security.repository.CredencialWebRepository;
import com.banquito.core.security.service.CredencialWebService;
import com.banquito.core.shared.exception.BusinessException;
import com.banquito.core.shared.exception.ResourceNotFoundException;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class CredencialWebServiceImpl implements CredencialWebService {

    private final CredencialWebRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final ClienteRepository clienteRepository;

    @Override
    @Transactional(readOnly = true)
    public CredencialWebResponse obtenerPorUsername(String username) {
        CredencialWeb credencial = repository.findByUsuario(username)
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Credencial web no encontrada: " + username
                ));

        return SeguridadMapper.toResponse(credencial);
    }

    @Override
    @Transactional(readOnly = true)
    public boolean validarEstado(String username, EstadoCredencialWebEnum estadoRequerido) {
        CredencialWeb credencial = repository.findByUsuario(username)
                .orElseThrow(() -> new ResourceNotFoundException(
                        "Credencial web no encontrada: " + username
                ));

        return credencial.getEstado() == estadoRequerido;
    }

    @Override
    @Transactional
    public CredencialWebResponse crear(Integer clienteId, String usuario, String contrasena) {
        repository.findByUsuario(usuario)
                .ifPresent(c -> {
                    throw new BusinessException("Ya existe una credencial con el usuario: " + usuario);
                });

        Cliente cliente = clienteRepository.findById(clienteId)
                .orElseThrow(() -> new ResourceNotFoundException("Cliente no encontrado: " + clienteId));

        CredencialWeb credencial = new CredencialWeb();
        credencial.setCliente(cliente);
        credencial.setUsuario(usuario);
        credencial.setPasswordHash(passwordEncoder.encode(contrasena));
        credencial.setEstado(EstadoCredencialWebEnum.ACTIVO);

        CredencialWeb credencialGuardada = repository.save(credencial);

        return SeguridadMapper.toResponse(credencialGuardada);
    }
}
