package app.antigravity.remote.service

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import app.antigravity.remote.MainActivity
import app.antigravity.remote.R
import app.antigravity.remote.i18n.LanguagePreference
import app.antigravity.remote.i18n.forLocale

/**
 * Foreground Service declared as `foregroundServiceType="remoteMessaging"`.
 * - Started strictly while the Activity is in the foreground (never illegally from background).
 * - Notification channels use `VISIBILITY_PRIVATE` and NEVER expose a lock-screen "Allow" action (RT-02).
 */
class RemoteBridgeService : Service() {

    override fun onCreate() {
        super.onCreate()
        ensureChannels(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            else -> {
                val lang = LanguagePreference.resolve(intent?.getStringExtra(EXTRA_LANGUAGE_CODE))
                val locCtx = this.forLocale(lang)
                ensureChannels(locCtx)
                val statusText = intent?.getStringExtra(EXTRA_STATUS_TEXT)
                    ?: locCtx.getString(R.string.status_connected)
                val notification = buildOngoingNotification(locCtx, statusText)
                val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
                } else {
                    0
                }
                ServiceCompat.startForeground(this, NOTIF_ID_CONNECTION, notification, fgsType)
            }
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun buildOngoingNotification(locCtx: Context, statusText: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentPendingIntent = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_CONNECTION)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle(locCtx.getString(R.string.app_name))
            .setContentText(statusText)
            .setOngoing(true)
            .setSilent(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(contentPendingIntent)
            .build()
    }

    companion object {
        const val CHANNEL_CONNECTION = "bridge_connection"
        const val CHANNEL_ALERTS = "bridge_alerts"
        private const val NOTIF_ID_CONNECTION = 1001
        private const val NOTIF_ID_ALERT_BASE = 2000

        private const val ACTION_START_OR_UPDATE = "app.antigravity.remote.action.START_OR_UPDATE"
        private const val ACTION_STOP = "app.antigravity.remote.action.STOP"
        private const val EXTRA_STATUS_TEXT = "extra_status_text"
        private const val EXTRA_LANGUAGE_CODE = "extra_language_code"

        fun ensureChannels(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val connChannel = NotificationChannel(
                CHANNEL_CONNECTION,
                context.getString(R.string.notif_channel_connection),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
                setShowBadge(false)
            }
            val alertChannel = NotificationChannel(
                CHANNEL_ALERTS,
                context.getString(R.string.notif_channel_alerts),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            }
            nm.createNotificationChannel(connChannel)
            nm.createNotificationChannel(alertChannel)
        }

        /**
         * Safely starts or updates the Foreground Service only when OS allows foreground starts.
         */
        fun startOrUpdateForeground(
            context: Context,
            statusText: String,
            languageCode: String? = null
        ) {
            ensureChannels(context)
            val hostContext = context.applicationContext ?: context
            val intent = Intent(hostContext, RemoteBridgeService::class.java).apply {
                action = ACTION_START_OR_UPDATE
                putExtra(EXTRA_STATUS_TEXT, statusText)
                if (!languageCode.isNullOrBlank()) {
                    putExtra(EXTRA_LANGUAGE_CODE, languageCode)
                }
            }
            try {
                ContextCompat.startForegroundService(hostContext, intent)
            } catch (_: Throwable) {
                // Gracefully swallow ForegroundServiceStartNotAllowedException on API 31+ if backgrounded
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    val ignored = ForegroundServiceStartNotAllowedException::class.java.simpleName
                    ignored.length
                }
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, RemoteBridgeService::class.java).apply {
                action = ACTION_STOP
            }
            runCatching { context.startService(intent) }
        }

        /**
         * Posts a lock-screen-safe high-priority alert (NO quick Allow button, VISIBILITY_PRIVATE).
         * Tapping unlocks the phone and opens MainActivity to review the full command card.
         */
        fun postPrivateAlert(context: Context, title: String, publicSummary: String, alertId: Int = 1) {
            ensureChannels(context)
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val pending = PendingIntent.getActivity(
                context,
                alertId,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val publicVersion = NotificationCompat.Builder(context, CHANNEL_ALERTS)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(context.getString(R.string.app_name))
                .setContentText(context.getString(R.string.notif_attention_needed))
                .build()

            val notif = NotificationCompat.Builder(context, CHANNEL_ALERTS)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle(title)
                .setContentText(publicSummary)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setPublicVersion(publicVersion)
                .setContentIntent(pending)
                .build()

            runCatching { nm.notify(NOTIF_ID_ALERT_BASE + alertId, notif) }
        }
    }
}
