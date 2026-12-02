// Gradle init script, used with zap-extensions, which adds the task copyAddOnTests. It copies to zaproxy
// the test add-on of the add-on -PaddOn=<id>, the add-ons it depends on (transitively, through the
// zapAddOn configurations) and the add-ons -PextraAddOns=<id,id,...> with the ones they depend on.
// The add-ons are given by their project path relative to :addOns, e.g. webdrivers:webdriverlinux.
// It does not build all of the add-ons, which the general copyZapAddOn task does.

gradle.rootProject {
    tasks.register("copyAddOnTests") {
        group = "ZAP Add-On"
        description = "Copies the test add-on of -PaddOn=<id>, -PextraAddOns and their dependencies to zaproxy."

        val addOn = providers.gradleProperty("addOn")
        val extraAddOns = providers.gradleProperty("extraAddOns").orElse("")

        dependsOn(
            provider {
                val id = addOn.orNull ?: throw GradleException("Specify the add-on with -PaddOn=<id>.")
                val start =
                    listOf(":addOns:$id:${id}Test") +
                        extraAddOns.get().split(",").map(String::trim).filter(String::isNotEmpty).map { ":addOns:$it" }

                val found = linkedSetOf<String>()
                val pending = ArrayDeque(start)
                while (pending.isNotEmpty()) {
                    val path = pending.removeFirst()
                    if (!found.add(path)) {
                        continue
                    }
                    val project =
                        rootProject.findProject(path) ?: throw GradleException("Add-on project not found: $path")
                    project.configurations.findByName("zapAddOn")
                        ?.dependencies
                        ?.withType(ProjectDependency::class.java)
                        ?.forEach { pending.add(it.path) }
                }
                logger.lifecycle("Copying add-ons: ${found.joinToString { it.removePrefix(":addOns:") }}")
                found.map { "$it:copyZapAddOn" }
            },
        )
    }
}
