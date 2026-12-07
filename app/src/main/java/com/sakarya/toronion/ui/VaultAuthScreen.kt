package com.sakarya.toronion.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.sakarya.toronion.data.local.VaultRepository
import com.sakarya.toronion.ui.theme.PrivacyColors
import com.sakarya.toronion.ui.theme.TorOnionEmblem
import com.sakarya.toronion.ui.theme.TorOnionIcons

/**
 * Vault Access Screen (Create Encrypted Vault / Unlock Encrypted Vault).
 *
 * In Create Mode, captures a local-only encrypted Display Name (nickname) alongside the
 * Argon2id + SQLCipher passphrase. In Unlock Mode, strictly avoids displaying any local
 * profile metadata until the vault is successfully decrypted.
 */
@Composable
fun VaultAuthScreen(
    uiState: Month2UiState,
    onCreateVault: (displayName: String, passphrase: String, confirmPassphrase: String) -> Unit,
    onUnlockVault: (passphrase: String) -> Unit,
    onClearError: () -> Unit,
    modifier: Modifier = Modifier
) {
    var displayName by rememberSaveable { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var confirmPassphrase by remember { mutableStateOf("") }
    var passwordVisible by rememberSaveable { mutableStateOf(false) }

    val isCreateMode = !uiState.hasExistingVault

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = PrivacyColors.White
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding()
                .padding(horizontal = 24.dp, vertical = 28.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            TorOnionEmblem(modifier = Modifier.size(72.dp))

            Spacer(modifier = Modifier.height(14.dp))

            Text(
                text = "TorOnion",
                style = MaterialTheme.typography.headlineMedium,
                color = PrivacyColors.Slate900,
                fontWeight = FontWeight.Bold
            )

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = if (isCreateMode) {
                    "Create your local encrypted vault"
                } else {
                    "Enter your passphrase to unlock"
                },
                style = MaterialTheme.typography.bodyMedium,
                color = PrivacyColors.Slate500,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(28.dp))

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = PrivacyColors.SoftSurface,
                border = BorderStroke(1.dp, PrivacyColors.Divider)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    val fieldColors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = PrivacyColors.White,
                        unfocusedContainerColor = PrivacyColors.White,
                        disabledContainerColor = PrivacyColors.SoftSurface,
                        focusedBorderColor = PrivacyColors.Teal,
                        unfocusedBorderColor = PrivacyColors.Divider,
                        cursorColor = PrivacyColors.Teal,
                        focusedLabelColor = PrivacyColors.Teal
                    )

                    if (isCreateMode) {
                        OutlinedTextField(
                            value = displayName,
                            onValueChange = { input ->
                                if (input.length <= VaultRepository.MAX_DISPLAY_NAME_LENGTH) {
                                    displayName = input
                                }
                                if (uiState.authError != null) onClearError()
                            },
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("Display Name") },
                            placeholder = { Text("Choose a local nickname") },
                            supportingText = {
                                Text(
                                    text = "Stored locally & encrypted — no central account or phone number",
                                    color = PrivacyColors.Slate500
                                )
                            },
                            singleLine = true,
                            enabled = !uiState.isAuthenticating,
                            shape = RoundedCornerShape(12.dp),
                            colors = fieldColors,
                            keyboardOptions = KeyboardOptions(
                                capitalization = KeyboardCapitalization.Words,
                                imeAction = ImeAction.Next
                            )
                        )
                    }

                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = {
                            passphrase = it
                            if (uiState.authError != null) onClearError()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(if (isCreateMode) "Vault Passphrase" else "Passphrase") },
                        placeholder = { Text(if (isCreateMode) "At least 6 characters" else "Enter passphrase") },
                        singleLine = true,
                        enabled = !uiState.isAuthenticating,
                        shape = RoundedCornerShape(12.dp),
                        colors = fieldColors,
                        visualTransformation = if (passwordVisible) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            imeAction = if (isCreateMode) ImeAction.Next else ImeAction.Done
                        ),
                        keyboardActions = KeyboardActions(
                            onDone = {
                                if (!isCreateMode && !uiState.isAuthenticating) {
                                    onUnlockVault(passphrase)
                                }
                            }
                        ),
                        trailingIcon = {
                            IconButton(
                                onClick = { passwordVisible = !passwordVisible },
                                enabled = !uiState.isAuthenticating
                            ) {
                                Icon(
                                    imageVector = if (passwordVisible) {
                                        TorOnionIcons.VisibilityOff
                                    } else {
                                        TorOnionIcons.Visibility
                                    },
                                    contentDescription = if (passwordVisible) "Hide passphrase" else "Show passphrase",
                                    tint = PrivacyColors.Slate500
                                )
                            }
                        }
                    )

                    if (isCreateMode) {
                        OutlinedTextField(
                            value = confirmPassphrase,
                            onValueChange = {
                                confirmPassphrase = it
                                if (uiState.authError != null) onClearError()
                            },
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("Confirm Passphrase") },
                            singleLine = true,
                            enabled = !uiState.isAuthenticating,
                            shape = RoundedCornerShape(12.dp),
                            colors = fieldColors,
                            visualTransformation = if (passwordVisible) {
                                VisualTransformation.None
                            } else {
                                PasswordVisualTransformation()
                            },
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Password,
                                imeAction = ImeAction.Done
                            ),
                            keyboardActions = KeyboardActions(
                                onDone = {
                                    if (!uiState.isAuthenticating) {
                                        onCreateVault(displayName, passphrase, confirmPassphrase)
                                    }
                                }
                            )
                        )
                    }

                    if (uiState.isAuthenticating) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            LinearProgressIndicator(
                                modifier = Modifier.fillMaxWidth(),
                                color = PrivacyColors.Teal,
                                trackColor = PrivacyColors.Divider
                            )
                            Text(
                                text = "Deriving encryption key with Argon2id...",
                                style = MaterialTheme.typography.bodySmall,
                                color = PrivacyColors.Teal
                            )
                        }
                    }

                    if (uiState.authError != null) {
                        Surface(
                            color = PrivacyColors.CrimsonSoft,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, PrivacyColors.Crimson.copy(alpha = 0.25f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = uiState.authError,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                style = MaterialTheme.typography.bodySmall,
                                color = PrivacyColors.CrimsonDark
                            )
                        }
                    }

                    Button(
                        onClick = {
                            if (isCreateMode) {
                                onCreateVault(displayName, passphrase, confirmPassphrase)
                            } else {
                                onUnlockVault(passphrase)
                            }
                        },
                        enabled = !uiState.isAuthenticating,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = PrivacyColors.Teal,
                            contentColor = PrivacyColors.White
                        )
                    ) {
                        if (uiState.isAuthenticating) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = PrivacyColors.White
                            )
                            Spacer(modifier = Modifier.width(10.dp))
                            Text("Unlocking...", style = MaterialTheme.typography.labelLarge)
                        } else {
                            Text(
                                text = if (isCreateMode) "Create Encrypted Vault" else "Unlock Vault",
                                style = MaterialTheme.typography.labelLarge
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(20.dp))

            Text(
                text = "Peer-to-peer over Tor v3 • Protected with Argon2id & SQLCipher AES-256",
                style = MaterialTheme.typography.bodySmall,
                color = PrivacyColors.Slate500,
                textAlign = TextAlign.Center
            )

            uiState.lastDerivationTimeMs?.let { ms ->
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Last Argon2id derivation: $ms ms",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = PrivacyColors.Slate400
                )
            }
        }
    }
}
