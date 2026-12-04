import { dateI18n, getSettings } from '@wordpress/date';
import { __, _n, sprintf } from '@wordpress/i18n';

export const SEVERITIES = [ 'critical', 'high', 'medium', 'low', 'info' ];

/** The order of a severity: the worst first when sorted from the highest. */
export const severityRank = ( severity ) =>
	( { critical: 4, high: 3, medium: 2, low: 1 } )[ severity ] ?? 0;

export const severityLabel = ( severity ) =>
	( {
		critical: __( 'Critical', 'pollora-hornet' ),
		high: __( 'High', 'pollora-hornet' ),
		medium: __( 'Medium', 'pollora-hornet' ),
		low: __( 'Low', 'pollora-hornet' ),
		info: __( 'Info', 'pollora-hornet' ),
	} )[ severity ] ?? severity;

export const statusLabel = ( status ) =>
	( {
		open: __( 'Open', 'pollora-hornet' ),
		unknown: __( 'Not verified', 'pollora-hornet' ),
		ignored: __( 'Set aside', 'pollora-hornet' ),
		pass: __( 'Passes', 'pollora-hornet' ),
		none: __( 'Not scanned', 'pollora-hornet' ),
	} )[ status ] ?? status;

/** "3 hours ago", from an age in seconds. */
export const ago = ( seconds ) => {
	if ( seconds === null || seconds === undefined ) {
		return __( 'never', 'pollora-hornet' );
	}
	if ( seconds < 90 ) {
		return __( 'just now', 'pollora-hornet' );
	}
	const minutes = Math.round( seconds / 60 );
	if ( minutes < 90 ) {
		return sprintf( _n( '%d minute ago', '%d minutes ago', minutes, 'pollora-hornet' ), minutes );
	}
	const hours = Math.round( minutes / 60 );
	if ( hours < 48 ) {
		return sprintf( _n( '%d hour ago', '%d hours ago', hours, 'pollora-hornet' ), hours );
	}
	const days = Math.round( hours / 24 );
	return sprintf( _n( '%d day ago', '%d days ago', days, 'pollora-hornet' ), days );
};

/** How long a scan may wait before the screen says why: a system cron runs once a minute. */
export const PATIENCE = 75;

/**
 * Whether to say why the scan waits: it was asked for long enough ago, or the server says its task is overdue (after a reload,
 * the screen does not know since when it waits).
 */
export const isStuck = ( scan, waitedFor ) =>
	scan.status !== 'running' && ( Boolean( scan.overdue ) || ( scan.status === 'queued' && waitedFor >= PATIENCE ) );

/** The sentence at the top of the overview. */
export const headline = ( status ) => {
	const { open, unknown } = status.counts;
	if ( open === 0 && unknown === 0 ) {
		return __( 'Nothing needs your attention.', 'pollora-hornet' );
	}
	if ( open === 0 ) {
		return sprintf(
			/* translators: %d: number of checks that could not be verified */
			_n(
				'No open finding, but %d could not be verified.',
				'No open finding, but %d could not be verified.',
				unknown,
				'pollora-hornet'
			),
			unknown
		);
	}
	return sprintf(
		/* translators: %d: number of open findings */
		_n( '%d open finding.', '%d open findings.', open, 'pollora-hornet' ),
		open
	);
};

export const sourceLabel = ( source ) =>
	( {
		web: __( 'Website', 'pollora-hornet' ),
		admin: __( 'Administration', 'pollora-hornet' ),
		rest: __( 'REST API', 'pollora-hornet' ),
		ajax: __( 'Ajax', 'pollora-hornet' ),
		xmlrpc: __( 'XML-RPC', 'pollora-hornet' ),
		cli: __( 'Command line', 'pollora-hornet' ),
		cron: __( 'Scheduled task', 'pollora-hornet' ),
	} )[ source ] ?? source;

/** A group of events, as the filter of the journal names it. */
export const groupLabel = ( group ) =>
	( {
		login: __( 'Logins', 'pollora-hornet' ),
		user: __( 'Accounts', 'pollora-hornet' ),
		plugin: __( 'Plugins', 'pollora-hornet' ),
		theme: __( 'Themes', 'pollora-hornet' ),
		core: __( 'WordPress core', 'pollora-hornet' ),
		option: __( 'Settings', 'pollora-hornet' ),
		hornet: 'Hornet',
	} )[ group ] ?? group;

/** Who or what an event is about: an identifier, said as it is, except the one that is a phrase. */
export const subjectLabel = ( subject ) =>
	subject === 'unknown account' ? __( 'Unknown account', 'pollora-hornet' ) : subject;

const detailKey = ( key ) =>
	( {
		reason: __( 'Reason', 'pollora-hornet' ),
		from: __( 'Before', 'pollora-hornet' ),
		to: __( 'After', 'pollora-hornet' ),
		added: __( 'Added', 'pollora-hornet' ),
		removed: __( 'Removed', 'pollora-hornet' ),
		role: __( 'Role', 'pollora-hornet' ),
		name: __( 'Name', 'pollora-hornet' ),
		version: __( 'Version', 'pollora-hornet' ),
		method: __( 'Method', 'pollora-hornet' ),
		second_factor: __( 'Second factor', 'pollora-hornet' ),
		revalidation: __( 'Confirmed again', 'pollora-hornet' ),
		of: __( 'Counted', 'pollora-hornet' ),
		limit: __( 'Limit', 'pollora-hornet' ),
		seconds: __( 'Period in seconds', 'pollora-hornet' ),
		failed: __( 'Open findings', 'pollora-hornet' ),
		unknown: __( 'Checks not verified', 'pollora-hornet' ),
		via: __( 'Through', 'pollora-hornet' ),
	} )[ key ] ?? key;

const roleName = ( role ) =>
	( {
		administrator: __( 'Administrator', 'pollora-hornet' ),
		editor: __( 'Editor', 'pollora-hornet' ),
		author: __( 'Author', 'pollora-hornet' ),
		contributor: __( 'Contributor', 'pollora-hornet' ),
		subscriber: __( 'Subscriber', 'pollora-hornet' ),
	} )[ role ] ?? role;

/**
 * One value of the details. Only the words Hornet itself writes are translated, and only where it writes them: the reason of a finding
 * that is set aside is what a person typed, `from` of a theme is a folder name, and a code that is not known stays as it is.
 */
const detailValue = ( type, key, value ) => {
	if ( value === true ) {
		return __( 'yes', 'pollora-hornet' );
	}
	const text = String( value );
	if ( type.startsWith( 'user.' ) && [ 'role', 'from', 'to', 'added', 'removed' ].includes( key ) ) {
		return text === '' ? '—' : text.split( ',' ).map( roleName ).join( ', ' );
	}
	if ( type === 'login.failed' && key === 'reason' ) {
		return (
			( {
				incorrect_password: __( 'wrong password', 'pollora-hornet' ),
				invalid_username: __( 'unknown login', 'pollora-hornet' ),
				invalid_email: __( 'unknown email address', 'pollora-hornet' ),
			} )[ text ] ?? text
		);
	}
	if ( key === 'second_factor' && text === 'pending' ) {
		return __( 'still to pass', 'pollora-hornet' );
	}
	if ( key === 'of' && text === 'second_factor' ) {
		return __( 'second factor attempts', 'pollora-hornet' );
	}
	if ( key === 'via' && text === 'ability' ) {
		return __( 'an AI agent', 'pollora-hornet' );
	}
	return text;
};

/** The facts that go with an event, in the language of the person; empty when there are none. */
export const detailsLabel = ( type, details ) =>
	Object.entries( details ?? {} )
		.map( ( [ key, value ] ) =>
			key === 'changed' && value === true
				? __( 'value changed', 'pollora-hornet' )
				: sprintf(
						/* translators: 1: what a detail of an event is, 2: its value */
						__( '%1$s: %2$s', 'pollora-hornet' ),
						detailKey( key ),
						detailValue( String( type ), key, value )
				  )
		)
		.join( ', ' );

/** A moment given as a timestamp in seconds, in the format and time zone of the site and the language of the person. */
export const whenLabel = ( seconds ) =>
	seconds ? dateI18n( getSettings().formats.datetime, seconds * 1000 ) : '—';

/** What a grade means, in a word. */
export const gradeLabel = ( grade ) =>
	( {
		A: __( 'Solid', 'pollora-hornet' ),
		B: __( 'Good', 'pollora-hornet' ),
		C: __( 'Fragile', 'pollora-hornet' ),
		D: __( 'Weak', 'pollora-hornet' ),
		E: __( 'At risk', 'pollora-hornet' ),
		F: __( 'Critical', 'pollora-hornet' ),
	} )[ grade ] ?? grade;

/** The open findings that cost the most points, with what they cost: what to fix first. */
export const fixFirst = ( findings, costs, many = 3 ) =>
	Object.entries( costs ?? {} )
		.sort( ( a, b ) => b[ 1 ] - a[ 1 ] )
		.slice( 0, many )
		.map( ( [ check, points ] ) => ( { ...findings.find( ( finding ) => finding.check === check ), check, points } ) )
		.filter( ( item ) => item.label );

/** Cuts a sentence at its backticks: what is between two of them is code. A lone backtick is a character like another. */
export const codeSegments = ( sentence ) => {
	const parts = String( sentence ?? '' ).split( '`' );
	if ( parts.length % 2 === 0 ) {
		return [ { text: String( sentence ), code: false } ];
	}
	return parts.map( ( text, index ) => ( { text, code: index % 2 === 1 } ) ).filter( ( part ) => part.text !== '' );
};

/** The tab of the policy reports: only for a site that collects them, or that still keeps some. */
export const showsCspReports = ( csp ) => Boolean( csp?.collect || csp?.entries?.length || csp?.discarded );
