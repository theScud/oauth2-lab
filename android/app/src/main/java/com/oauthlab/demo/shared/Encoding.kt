package com.oauthlab.demo.shared

import android.util.Base64
import java.security.MessageDigest
import java.security.SecureRandom

private const val B64URL = Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP

/** Base64 with the URL-safe alphabet and no padding (RFC 4648 §5). */
fun ByteArray.base64Url(): String = Base64.encodeToString(this, B64URL)

fun String.base64Url(): String = toByteArray().base64Url()

fun String.decodeBase64Url(): ByteArray = Base64.decode(this, B64URL)

fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

fun randomBase64Url(byteCount: Int): String = ByteArray(byteCount).also { SecureRandom().nextBytes(it) }.base64Url()
