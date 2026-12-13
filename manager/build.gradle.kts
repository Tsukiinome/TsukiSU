plugins {
    alias(libs.plugins.agp.app) apply false
    alias(libs.plugins.kotlin) apply false
    alias(libs.plugins.compose.compiler) apply false
}

extra["androidMinSdkVersion"] = 29
extra["androidTargetSdkVersion"] = 37
extra["androidCompileSdkVersion"] = 37
extra["androidCompileSdkVersionMinor"] = 2
extra["androidBuildToolsVersion"] = "37.0.0"
extra["androidCompileNdkVersion"] = libs.versions.ndk.get()
extra["androidSourceCompatibility"] = JavaVersion.VERSION_21
extra["androidTargetCompatibility"] = JavaVersion.VERSION_21
extra["managerVersionCode"] = getVersionCode()
extra["managerVersionName"] = getVersionName()

fun getGitCommitCount(): Int {
    val process = Runtime.getRuntime().exec(arrayOf("git", "rev-list", "--count", "HEAD"))
    return process.inputStream.bufferedReader().use { it.readText().trim().toInt() }
}

fun getVersionCode(): Int {
    val commitCount = getGitCommitCount()
    return 30000 + commitCount
}

fun getGitShortHash(): String {
    val process = Runtime.getRuntime().exec(arrayOf("git", "rev-parse", "--short=8", "HEAD"))
    return process.inputStream.bufferedReader().use { it.readText().trim() }
}

/**
 * TsukiSU's version name tracks upstream KowSU's own version tag (vMAJOR.MINOR.PATCH),
 * offset by +1 on the major number, so a glance at the two filenames side by side shows
 * they're in sync without the two projects sharing a numbering scheme outright. The short
 * commit hash is kept too (as "-gHASH", same shape as `git describe`'s own suffix) so a
 * specific build is still traceable to an exact commit.
 *
 * `kowsu_version.txt` (repo root) holds the MAJOR.MINOR.PATCH of the upstream KowSU
 * version we last synced against (e.g. upstream tag "v3.3.2-33-g05fa1d8f" -> "3.3.2").
 * Update that file by hand whenever upstream bumps its version tag; this function does
 * the rest. It intentionally ignores upstream's own "-NN-gHASH" describe suffix, since
 * that part is upstream's own commit-count/hash, not a version bump.
 */
fun getVersionName(): String {
    val versionFile = rootProject.file("../kowsu_version.txt")
    val raw = versionFile.readText().trim()
    val parts = raw.removePrefix("v").split(".")
    require(parts.size == 3) {
        "kowsu_version.txt must contain MAJOR.MINOR.PATCH (e.g. \"3.3.2\"), got \"$raw\""
    }
    val (major, minor, patch) = parts.map { it.toInt() }
    return "v${major + 1}.$minor.$patch-g${getGitShortHash()}"
}
