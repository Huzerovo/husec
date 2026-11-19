package dev.husec.authenticator

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.fragment.app.FragmentActivity
import dev.husec.authenticator.authn.BiometricGate
import dev.husec.authenticator.ui.AppRoot
import dev.husec.authenticator.ui.HusecTheme

class MainActivity : FragmentActivity() {

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        setContent {
            HusecTheme {
                AppRoot(this)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        BiometricGate.attach(this)
        ServerController.refresh()
    }

    override fun onPause() {
        BiometricGate.detach(this)
        super.onPause()
    }
}
