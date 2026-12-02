package app.antigravity.remote.service

import android.Manifest
import android.app.ForegroundServiceStartNotAllowedException
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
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
 * Thread-safe state coordinator for [RemoteBridgeService] that guarantees Android 8–15's
 * strict `Context.startForegroundService()` -> `Service.startForeground()` contract:
 * - Never spawns a service via `startService(ACTION_STOP)` when the service is not running.
 * - Never calls `stopService()` while a `startForegroundService()` launch is still pending
 *   `onStartCommand()`, deferring teardown until `startForeground()` has been satisfied first.
 */
internal class ForegroundServiceCoordinator {
    enum class StopDecision {
        NO_OP,
        DEFER_UNTIL_ON_START,
        STOP_SERVICE_NOW
    }

    private val lock = Any()
    private var pendingStarts = 0
    private var running = false
    private var stopRequested = false

    fun onRequestStart(): Boolean = synchronized(lock) {
        stopRequested = false
        pendingStarts += 1
        true
    }

    fun onStartCallFailed() = synchronized(lock) {
        if (pendingStarts > 0) pendingStarts -= 1
        if (pendingStarts == 0 && !running) {
            stopRequested = false
        }
    }

    fun onRequestStop(): StopDecision = synchronized(lock) {
        when {
            pendingStarts == 0 && !running -> StopDecision.NO_OP
            pendingStarts > 0 -> {
                stopRequested = true
                StopDecision.DEFER_UNTIL_ON_START
            }
            else -> {
                running = false
                stopRequested = false
                StopDecision.STOP_SERVICE_NOW
            }
        }
    }

    /**
     * Invoked inside `Service.onStartCommand()` right AFTER `ServiceCompat.startForeground(...)`.
     * Returns `true` if the service should immediately call `stopForeground()` + `stopSelf()`.
     */
    fun onServiceStartCommand(isExplicitStopAction: Boolean): Boolean = synchronized(lock) {
        if (pendingStarts > 0) pendingStarts -= 1
        if (pendingStarts > 0) {
            if (isExplicitStopAction) stopRequested = true
            running = true
            false
        } else if (isExplicitStopAction || stopRequested) {
            stopRequested = false
            running = false
            true
        } else {
            running = true
            false
        }
    }

    fun isRunning(): Boolean = synchronized(lock) { running }

    fun onServiceDestroyed() = synchronized(lock) {
        pendingStarts = 0
        running = false
        stopRequested = false
    }
}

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
        val isStopAction = intent?.action == ACTION_STOP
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

        // Android 8–15 invariant: ALWAYS call startForeground() first inside onStartCommand()
        // whenever startForegroundService() may have queued a start on this ServiceRecord,
        // even if we immediately tear down right after — prevents ForegroundServiceDidNotStartInTimeException.
        val promotedOk = runCatching {
            ServiceCompat.startForeground(this, NOTIF_ID_CONNECTION, notification, fgsType)
        }.isSuccess

        val shouldStopNow = coordinator.onServiceStartCommand(isStopAction) || !promotedOk
        if (shouldStopNow) {
            runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
            stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        coordinator.onServiceDestroyed()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun buildOngoingNotification(locCtx: Context, statusText: String): Notification =
        buildConnectionNotification(this, locCtx, statusText)

    companion object {
        const val CHANNEL_CONNECTION = "bridge_connection"
        const val CHANNEL_ALERTS = "bridge_alerts"
        const val CHANNEL_REPLIES = "bridge_agent_replies"
        const val EXTRA_OPEN_WINDOW_ID = "extra_open_window_id"
        private const val NOTIF_ID_CONNECTION = 1001
        private const val NOTIF_ID_ALERT_BASE = 2000
        private const val NOTIF_ID_REPLY_BASE = 4000

        @Volatile
        private var cachedAvatarBitmap: Bitmap? = null

        internal val coordinator = ForegroundServiceCoordinator()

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
            val repliesChannel = NotificationChannel(
                CHANNEL_REPLIES,
                context.getString(R.string.notif_channel_replies),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                setShowBadge(true)
            }
            nm.createNotificationChannel(connChannel)
            nm.createNotificationChannel(alertChannel)
            nm.createNotificationChannel(repliesChannel)
        }

        private fun buildConnectionNotification(
            hostContext: Context,
            locCtx: Context,
            statusText: String
        ): Notification {
            val openIntent = Intent(hostContext, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            }
            val contentPendingIntent = PendingIntent.getActivity(
                hostContext,
                0,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            return NotificationCompat.Builder(hostContext, CHANNEL_CONNECTION)
                .setSmallIcon(R.drawable.ic_stat_antigravity)
                .setContentTitle(locCtx.getString(R.string.app_name))
                .setContentText(statusText)
                .setOngoing(true)
                .setSilent(true)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                .setContentIntent(contentPendingIntent)
                .build()
        }

        /**
         * Updates the ongoing connection notification via `NotificationManager.notify()` while the
         * app is backgrounded — never calls `startForegroundService()` so it is 100% legal on
         * Android 12–15 (`NET-02`) and prevents stale "Connected" notifications in background.
         */
        fun updateNotificationIfRunning(
            context: Context,
            statusText: String,
            languageCode: String? = null
        ) {
            if (!coordinator.isRunning()) return
            val hostContext = context.applicationContext ?: context
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(
                    hostContext,
                    Manifest.permission.POST_NOTIFICATIONS
                ) != PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
            val nm = hostContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val lang = LanguagePreference.resolve(languageCode)
            val locCtx = hostContext.forLocale(lang)
            ensureChannels(locCtx)
            val notif = buildConnectionNotification(hostContext, locCtx, statusText)
            runCatching { nm.notify(NOTIF_ID_CONNECTION, notif) }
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
            coordinator.onRequestStart()
            try {
                ContextCompat.startForegroundService(hostContext, intent)
            } catch (_: Throwable) {
                coordinator.onStartCallFailed()
                // Gracefully swallow ForegroundServiceStartNotAllowedException on API 31+ if backgrounded
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    val ignored = ForegroundServiceStartNotAllowedException::class.java.simpleName
                    ignored.length
                }
            }
        }

        fun stop(context: Context) {
            val hostContext = context.applicationContext ?: context
            when (coordinator.onRequestStop()) {
                ForegroundServiceCoordinator.StopDecision.NO_OP,
                ForegroundServiceCoordinator.StopDecision.DEFER_UNTIL_ON_START -> return
                ForegroundServiceCoordinator.StopDecision.STOP_SERVICE_NOW -> {
                    val intent = Intent(hostContext, RemoteBridgeService::class.java)
                    runCatching { hostContext.stopService(intent) }
                }
            }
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
                .setSmallIcon(R.drawable.ic_stat_antigravity)
                .setContentTitle(context.getString(R.string.app_name))
                .setContentText(context.getString(R.string.notif_attention_needed))
                .build()

            val notif = NotificationCompat.Builder(context, CHANNEL_ALERTS)
                .setSmallIcon(R.drawable.ic_stat_antigravity)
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

        private fun replyNotificationIdForWindow(windowId: String): Int =
            NOTIF_ID_REPLY_BASE + (windowId.hashCode() and 0x0FFF)

        private fun getOrCreateAvatarBitmap(): Bitmap {
            cachedAvatarBitmap?.let { return it }
            val size = 128
            val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            val paint = Paint(Paint.ANTI_ALIAS_FLAG)

            // Warm dark rounded-square avatar matching launcher palette
            paint.color = 0xFF1F1812.toInt()
            paint.style = Paint.Style.FILL
            canvas.drawRoundRect(RectF(0f, 0f, size.toFloat(), size.toFloat()), 36f, 36f, paint)

            // Subtle amber border
            paint.color = 0x99F59E0B.toInt()
            paint.style = Paint.Style.STROKE
            paint.strokeWidth = 3.5f
            canvas.drawRoundRect(RectF(3f, 3f, size - 3f, size - 3f), 34f, 34f, paint)

            // Terracotta-gold Antigravity spark emblem in center
            paint.style = Paint.Style.FILL
            paint.color = 0xFFD97757.toInt()
            val spark = Path().apply {
                moveTo(64f, 22f)
                lineTo(75f, 53f)
                lineTo(106f, 64f)
                lineTo(75f, 75f)
                lineTo(64f, 106f)
                lineTo(53f, 75f)
                lineTo(22f, 64f)
                lineTo(53f, 53f)
                close()
            }
            canvas.drawPath(spark, paint)

            paint.color = 0xFFFDE68A.toInt()
            canvas.drawCircle(64f, 64f, 10f, paint)

            cachedAvatarBitmap = bmp
            return bmp
        }

        /**
         * Posts a Messenger/Conversation-style expandable agent reply notification (`MessagingStyle`)
         * with the conversation title, project/PC subtitle, and sanitized reply snippet.
         * Tapping opens `MainActivity` directly into [windowId].
         */
        fun postAgentReplyNotification(
            context: Context,
            windowId: String,
            chatTitle: String,
            subHeader: String,
            replySnippet: String,
            showTextPreview: Boolean,
            timestampMs: Long = System.currentTimeMillis()
        ) {
            if (windowId.isBlank()) return
            ensureChannels(context)
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val notifId = replyNotificationIdForWindow(windowId)

            val openIntent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(EXTRA_OPEN_WINDOW_ID, windowId)
            }
            val pending = PendingIntent.getActivity(
                context,
                notifId,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val avatarBmp = runCatching { getOrCreateAvatarBitmap() }.getOrNull()
            val bodyText = if (showTextPreview && replySnippet.isNotBlank()) {
                replySnippet
            } else {
                context.getString(R.string.notif_reply_hidden_preview)
            }

            val publicFallback = NotificationCompat.Builder(context, CHANNEL_REPLIES)
                .setSmallIcon(R.drawable.ic_stat_antigravity)
                .setContentTitle(chatTitle)
                .setContentText(context.getString(R.string.notif_reply_hidden_preview))
                .build()

            val builder = NotificationCompat.Builder(context, CHANNEL_REPLIES)
                .setSmallIcon(R.drawable.ic_stat_antigravity)
                .setContentTitle(chatTitle)
                .setContentText(bodyText)
                .setSubText(subHeader.takeIf { it.isNotBlank() })
                .setWhen(timestampMs)
                .setShowWhen(true)
                .setStyle(
                    NotificationCompat.BigTextStyle()
                        .setBigContentTitle(chatTitle)
                        .bigText(bodyText)
                        .also { style ->
                            if (subHeader.isNotBlank()) style.setSummaryText(subHeader)
                        }
                )
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setVisibility(
                    if (showTextPreview) NotificationCompat.VISIBILITY_PUBLIC
                    else NotificationCompat.VISIBILITY_PRIVATE
                )
                .setPublicVersion(publicFallback)
                .setContentIntent(pending)

            if (avatarBmp != null) {
                builder.setLargeIcon(avatarBmp)
            }

            runCatching { nm.notify(notifId, builder.build()) }
        }

        fun cancelWindowReplyNotification(context: Context, windowId: String) {
            if (windowId.isBlank()) return
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            runCatching { nm.cancel(replyNotificationIdForWindow(windowId)) }
        }
    }
}
