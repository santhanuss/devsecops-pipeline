# 🛡️ Security Auto-Fix Report

**Generated:** 2025-12-26T11:51:33.690849


## 📊 Summary

- ✅ **Fixes Applied:** 0
- ⚠️  **Manual Review Required:** 4
- 🔴 **Critical Issues:** 3
- 🟠 **High Issues:** 0
- 🟡 **Medium Issues:** 1


## ⚠️  Issues Requiring Manual Review

### HARDCODED_PASSWORD - CRITICAL
**File:** `vulnerable_app.py`
**Description:** Hardcoded secret detected - move to environment variable
**Recommendation:** <use environment variable>

### HARDCODED_API_KEY - CRITICAL
**File:** `vulnerable_app.py`
**Description:** Hardcoded secret detected - move to environment variable
**Recommendation:** <use environment variable>

### INSECURE_RANDOM - MEDIUM
**File:** `vulnerable_app.py`
**Description:** Use secrets module for cryptographic randomness
**Recommendation:** secrets.SystemRandom()

### HARDCODED_API_KEY - CRITICAL
**File:** `app.py`
**Description:** Hardcoded secret detected - move to environment variable
**Recommendation:** <use environment variable>
