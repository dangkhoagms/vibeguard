<?php
/**
 * Plugin Name: My Booking
 * Version: 1.0.0
 */

add_action( 'wp_ajax_nopriv_mb_save_settings', 'mb_save_settings' );
add_action( 'wp_ajax_mb_save_settings', 'mb_save_settings' );
function mb_save_settings() {
	update_option( 'mb_settings', $_POST['settings'] );
	wp_send_json_success();
}

add_action( 'wp_ajax_mb_delete_booking', 'mb_delete_booking' );
function mb_delete_booking() {
	global $wpdb;
	$wpdb->delete( $wpdb->prefix . 'bookings', array( 'id' => (int) $_POST['id'] ) );
}

add_action( 'wp_ajax_mb_cancel_booking', 'mb_cancel_booking' );
function mb_cancel_booking() {
	check_ajax_referer( 'mb_cancel' );
	if ( ! current_user_can( 'edit_posts' ) ) {
		wp_die( '', 403 );
	}
	global $wpdb;
	$wpdb->update( $wpdb->prefix . 'bookings', array( 'status' => 'cancelled' ), array( 'id' => absint( $_POST['id'] ) ) );
}

function mb_search() {
	global $wpdb;
	$q = $_GET['q'];
	$rows = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}bookings WHERE name = '$q'" );
	$safe = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}bookings WHERE name = %s", $q ) );
	echo $_GET['q'];
	echo esc_html( $_GET['q'] );
	return $rows;
}

add_action( 'rest_api_init', function () {
	register_rest_route( 'mb/v1', '/bookings', array(
		'methods'  => 'POST',
		'callback' => 'mb_rest_create',
	) );
	register_rest_route( 'mb/v1', '/bookings/(?P<id>\d+)', array(
		'methods'             => WP_REST_Server::DELETABLE,
		'callback'            => 'mb_rest_delete',
		'permission_callback' => function () {
			return current_user_can( 'manage_options' );
		},
	) );
	register_rest_route( 'mb/v1', '/slots', array(
		'methods'  => 'GET',
		'callback' => 'mb_rest_slots',
	) );
} );

function mb_import() {
	$data = unserialize( base64_decode( $_POST['payload'] ) );
	extract( $_POST );
	move_uploaded_file( $_FILES['file']['tmp_name'], WP_CONTENT_DIR . '/uploads/' . $_FILES['file']['name'] );
	return $data;
}
